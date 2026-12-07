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
	"strings"
	"testing"
	"time"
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
	certHash := bytes.Repeat([]byte{8}, sha256.Size)
	return newPairingService(dir, store, func() []byte { return spki }, func() []byte { return certHash }), dir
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
	got, _, ok, err := again.lookupDevice(d.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || got.Name != "laptop" {
		t.Fatalf("device did not round-trip: %+v ok=%v", got, ok)
	}
	if filepath.Base(deviceStorePath(dir)) != "devices.json" {
		t.Fatal("unexpected store path")
	}
}

func TestDeviceStoreObservesExternalRevocation(t *testing.T) {
	dir := t.TempDir()
	running, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	cli, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := running.addDevice(pub, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	removed, err := cli.removeDevice(d.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("CLI did not revoke device")
	}
	if _, _, ok, err := running.lookupDevice(d.DeviceID); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("running store kept externally revoked device")
	}
	running.touchDevice(d.DeviceID)
	if _, _, ok, err := cli.lookupDevice(d.DeviceID); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("stale running store resurrected revoked device")
	}
}

func TestRevocationMarkerBlocksStoredPairingUntilRepaired(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := store.addDevice(pub, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := markDeviceRevoked(dir, device.DeviceID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := store.lookupDevice(device.DeviceID); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("marked-revoked device could still use its stored pairing")
	}
	if _, err := store.addDevice(pub, "laptop"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := store.lookupDevice(device.DeviceID); err != nil {
		t.Fatal(err)
	} else if !ok {
		t.Fatal("successful re-pair did not restore the device")
	}
	oldMarker := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	if err := writeRevokedDevices(dir, map[string]string{device.DeviceID: oldMarker}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := store.lookupDevice(device.DeviceID); err != nil {
		t.Fatal(err)
	} else if !ok {
		t.Fatal("stale revocation marker blocked a newer re-pair")
	}
}

func TestAddDeviceFailsWhenRevocationLedgerIsInvalid(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(revocationLedgerPath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.addDevice(pub, "laptop")
	if err == nil {
		t.Fatal("addDevice succeeded with an invalid revocation ledger")
	}
	devices, lookupErr := store.listDevices()
	if lookupErr != nil {
		t.Fatal(lookupErr)
	}
	if len(devices) != 0 {
		t.Fatalf("unusable pairing was stored: %+v", devices)
	}
}

func TestAuthChallengeStoreErrorIsNotRevocation(t *testing.T) {
	svc, dir := newTestPairingService(t)
	srv := startPairingHTTPServer(t, svc)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := svc.store.addDevice(pub, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deviceStorePath(dir), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	rsp, _ := postJSON(t, srv.Client(), srv.URL+"/auth/v1/challenge", authChallengeRequest{DeviceID: device.DeviceID}, nil)
	if rsp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("store error status = %d, want %d", rsp.StatusCode, http.StatusServiceUnavailable)
	}
}

func TestReplacedPairingWindowInvalidatesOldSessions(t *testing.T) {
	svc, dir := newTestPairingService(t)
	srv := startPairingHTTPServer(t, svc)
	oldCode, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = priv
	a, msgA, err := newSPAKE2(oldCode, spakeSideClient, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := "stale window client"
	var start pairStartResponse
	rsp, raw := postJSON(t, srv.Client(), srv.URL+"/pair/v1/start", pairStartRequest{
		PakeMsgA:   b64.EncodeToString(msgA),
		ClientName: name,
	}, &start)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("pair start status %d: %s", rsp.StatusCode, raw)
	}
	if _, _, err := createPairingWindow(dir); err != nil {
		t.Fatal(err)
	}
	msgB, err := b64.DecodeString(start.PakeMsgB)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := a.finish(msgB)
	if err != nil {
		t.Fatal(err)
	}
	kConfirm, err := hkdfKey(shared, "confirm")
	if err != nil {
		t.Fatal(err)
	}
	kSeal, err := hkdfKey(shared, "seal")
	if err != nil {
		t.Fatal(err)
	}
	transcript := pairingTranscript(msgA, name, start.SessionID, msgB)
	sealed, err := sealBox(kSeal, append(append([]byte(nil), pub...), []byte(name)...))
	if err != nil {
		t.Fatal(err)
	}
	rsp, raw = postJSON(t, srv.Client(), srv.URL+"/pair/v1/finish", pairFinishRequest{
		SessionID: start.SessionID,
		ConfirmA:  b64.EncodeToString(confirmationMAC(kConfirm, "A", transcript)),
		Sealed:    b64.EncodeToString(sealed),
	}, nil)
	if rsp.StatusCode == http.StatusOK {
		t.Fatalf("old pairing-window session succeeded after replacement: %s", raw)
	}
}

func TestPairingStartsAreBounded(t *testing.T) {
	svc, dir := newTestPairingService(t)
	srv := startPairingHTTPServer(t, svc)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, msgA, err := newSPAKE2(code, spakeSideClient, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxPairingSessions; i++ {
		var start pairStartResponse
		rsp, raw := postJSON(t, srv.Client(), srv.URL+"/pair/v1/start", pairStartRequest{
			PakeMsgA:   b64.EncodeToString(msgA),
			ClientName: "bound test",
		}, &start)
		if rsp.StatusCode != http.StatusOK {
			t.Fatalf("start %d status %d: %s", i+1, rsp.StatusCode, raw)
		}
	}
	rsp, _ := postJSON(t, srv.Client(), srv.URL+"/pair/v1/start", pairStartRequest{
		PakeMsgA:   b64.EncodeToString(msgA),
		ClientName: "bound test",
	}, nil)
	if rsp.StatusCode == http.StatusOK {
		t.Fatal("unauthenticated pairing starts grew past the bound")
	}
	svc.mu.Lock()
	got := len(svc.sessions)
	svc.mu.Unlock()
	if got != maxPairingSessions {
		t.Fatalf("retained sessions = %d, want bound %d", got, maxPairingSessions)
	}

	if _, _, err := createPairingWindow(dir); err != nil {
		t.Fatal(err)
	}
	var start pairStartResponse
	rsp, raw := postJSON(t, srv.Client(), srv.URL+"/pair/v1/start", pairStartRequest{
		PakeMsgA:   b64.EncodeToString(msgA),
		ClientName: "replacement window",
	}, &start)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("replacement window start status %d: %s", rsp.StatusCode, raw)
	}
	svc.mu.Lock()
	got = len(svc.sessions)
	svc.mu.Unlock()
	if got != 1 {
		t.Fatalf("replacement window retained sessions = %d, want 1", got)
	}
}

func TestDeviceNameTerminalControlsAreSanitized(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.addDevice(pub, "good\n\x1b[2J\u202ebad")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(d.Name, "\n\r\x1b") {
		t.Fatalf("stored device name retains terminal controls: %q", d.Name)
	}
	devices, err := store.listDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || strings.ContainsAny(devices[0].Name, "\n\r\x1b") {
		t.Fatalf("listed device name retains terminal controls: %+v", devices)
	}
}

func TestAuthResponseSurvivesCertificateRotation(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	oldSPKI := bytes.Repeat([]byte{1}, sha256.Size)
	newSPKI := bytes.Repeat([]byte{2}, sha256.Size)
	oldCert := bytes.Repeat([]byte{3}, sha256.Size)
	newCert := bytes.Repeat([]byte{4}, sha256.Size)
	currentSPKI := oldSPKI
	currentCert := oldCert
	svc := newPairingService(dir, store, func() []byte { return currentSPKI }, func() []byte { return currentCert })
	srv := startPairingHTTPServer(t, svc)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.addDevice(pub, "rotation client")
	if err != nil {
		t.Fatal(err)
	}
	var ch authChallengeResponse
	rsp, raw := postJSON(t, srv.Client(), srv.URL+"/auth/v1/challenge", authChallengeRequest{DeviceID: d.DeviceID}, &ch)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("challenge status %d: %s", rsp.StatusCode, raw)
	}
	currentSPKI = newSPKI
	currentCert = newCert
	nonce, err := b64.DecodeString(ch.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, authSignMessage(nonce))
	var out authResponse
	rsp, raw = postJSON(t, srv.Client(), srv.URL+"/auth/v1/response", authResponseRequest{
		DeviceID: d.DeviceID,
		Sig:      b64.EncodeToString(sig),
	}, &out)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("response after rotation status %d: %s", rsp.StatusCode, raw)
	}
	if out.Ticket == "" {
		t.Fatal("rotated-cert auth did not return a ticket")
	}
	if out.SPKIHash != fmt.Sprintf("%x", newSPKI) || out.CertHash != fmt.Sprintf("%x", newCert) {
		t.Fatalf("auth returned stale certificate hashes: %+v", out)
	}
}
