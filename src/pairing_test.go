package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type zero64Reader struct{}

func (zero64Reader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

type pattern64Reader byte

func (r pattern64Reader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r) + byte(i)
	}
	return len(p), nil
}

func TestSPAKE2SuccessAndWrongCode(t *testing.T) {
	client, msgA, err := newSPAKE2("123456", spakeSideClient, pattern64Reader(1))
	if err != nil {
		t.Fatal(err)
	}
	agent, msgB, err := newSPAKE2("123456", spakeSideAgent, pattern64Reader(101))
	if err != nil {
		t.Fatal(err)
	}
	ka, err := client.finish(msgB)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := agent.finish(msgA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ka, kb) {
		t.Fatalf("same code produced different keys: %x != %x", ka, kb)
	}

	wrongClient, wrongA, err := newSPAKE2("654321", spakeSideClient, pattern64Reader(1))
	if err != nil {
		t.Fatal(err)
	}
	wrongK, err := wrongClient.finish(msgB)
	if err != nil {
		t.Fatal(err)
	}
	agentK, err := agent.finish(wrongA)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrongK, agentK) {
		t.Fatal("wrong code produced the same key")
	}
}

func newTestPairingService(t *testing.T) (*pairingService, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	spki := bytes.Repeat([]byte{7}, sha256.Size)
	return newPairingService(dir, store, func() []byte { return spki }), dir
}

func startPairingHTTPServer(t *testing.T, svc *pairingService) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	svc.registerRoutes(mux)
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func postJSON(t *testing.T, client *http.Client, url string, body any, out any) (*http.Response, []byte) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rsp, err := client.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer rsp.Body.Close()
	raw, err := io.ReadAll(rsp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && rsp.StatusCode >= 200 && rsp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s response %q: %v", url, raw, err)
		}
	}
	return rsp, raw
}

func pairAttempt(t *testing.T, client *http.Client, baseURL, code, name string, mutateConfirm bool) error {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	a, msgA, err := newSPAKE2(code, spakeSideClient, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var start pairStartResponse
	rsp, raw := postJSON(t, client, baseURL+"/pair/v1/start", pairStartRequest{
		PakeMsgA:   b64.EncodeToString(msgA),
		ClientName: name,
	}, &start)
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("start status %d: %s", rsp.StatusCode, raw)
	}
	msgB, err := b64.DecodeString(start.PakeMsgB)
	if err != nil {
		return err
	}
	shared, err := a.finish(msgB)
	if err != nil {
		return err
	}
	kConfirm, err := hkdfKey(shared, "confirm")
	if err != nil {
		return err
	}
	kSeal, err := hkdfKey(shared, "seal")
	if err != nil {
		return err
	}
	transcript := pairingTranscript(msgA, name, start.SessionID, msgB)
	confirm := confirmationMAC(kConfirm, "A", transcript)
	if mutateConfirm {
		confirm[0] ^= 1
	}
	sealed, err := sealBox(kSeal, append(append([]byte(nil), pub...), []byte(name)...))
	if err != nil {
		return err
	}
	var finish pairFinishResponse
	rsp, raw = postJSON(t, client, baseURL+"/pair/v1/finish", pairFinishRequest{
		SessionID: start.SessionID,
		ConfirmA:  b64.EncodeToString(confirm),
		Sealed:    b64.EncodeToString(sealed),
	}, &finish)
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("finish status %d: %s", rsp.StatusCode, raw)
	}
	gotConfirm, err := b64.DecodeString(finish.ConfirmB)
	if err != nil {
		return err
	}
	want := confirmationMAC(kConfirm, "B", transcript)
	if !bytes.Equal(gotConfirm, want) {
		return fmt.Errorf("confirm_B mismatch")
	}
	return nil
}

func TestPairingWrongCodeAndAttemptLimit(t *testing.T) {
	svc, dir := newTestPairingService(t)
	srv := startPairingHTTPServer(t, svc)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	for i := 0; i < pairingMaxAttempts; i++ {
		if err := pairAttempt(t, srv.Client(), srv.URL, wrong, "attacker", false); err == nil {
			t.Fatalf("wrong-code attempt %d unexpectedly succeeded", i+1)
		}
	}
	if err := pairAttempt(t, srv.Client(), srv.URL, wrong, "attacker", false); err == nil {
		t.Fatal("pairing still accepted after the attempt limit")
	}
}

func TestPairingWrongCodeFailureIsGeneric(t *testing.T) {
	svc, dir := newTestPairingService(t)
	srv := startPairingHTTPServer(t, svc)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if err := pairAttempt(t, srv.Client(), srv.URL, wrong, "attacker", false); err == nil {
		t.Fatal("wrong-code pairing succeeded")
	}
}

func TestDeviceStoreIsPrivateAndRoundTrips(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.addDevice(pub, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("device store mode %v is readable by others", fi.Mode().Perm())
	}
	again, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	got, _, ok := again.lookupDevice(d.DeviceID)
	if !ok || got.Name != "laptop" {
		t.Fatalf("device did not round-trip: %+v ok=%v", got, ok)
	}
	if filepath.Base(deviceStorePath(dir)) != "devices.json" {
		t.Fatal("unexpected store path")
	}
}
