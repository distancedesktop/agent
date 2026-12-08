package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type pairedTestDevice struct {
	priv       ed25519.PrivateKey
	pub        ed25519.PublicKey
	id         string
	name       string
	agentPub   ed25519.PublicKey
	agentSPKI  []byte
	agentCert  []byte
	sessionKey []byte
}

func pairTestDevice(t *testing.T, client *http.Client, baseURL, code, name string) *pairedTestDevice {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pairTestDeviceWithKey(t, client, baseURL, code, name, pub, priv)
}

func pairTestDeviceWithKey(t *testing.T, client *http.Client, baseURL, code, name string, pub ed25519.PublicKey, priv ed25519.PrivateKey) *pairedTestDevice {
	t.Helper()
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
		t.Fatalf("pair start status %d: %s", rsp.StatusCode, raw)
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
	confirm := confirmationMAC(kConfirm, "A", transcript)
	sealed, err := sealBox(kSeal, append(append([]byte(nil), pub...), []byte(name)...))
	if err != nil {
		t.Fatal(err)
	}
	var finish pairFinishResponse
	rsp, raw = postJSON(t, client, baseURL+"/pair/v1/finish", pairFinishRequest{
		SessionID: start.SessionID,
		ConfirmA:  b64.EncodeToString(confirm),
		Sealed:    b64.EncodeToString(sealed),
	}, &finish)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("pair finish status %d: %s", rsp.StatusCode, raw)
	}
	gotConfirm, err := b64.DecodeString(finish.ConfirmB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotConfirm, confirmationMAC(kConfirm, "B", transcript)) {
		t.Fatal("confirm_B mismatch")
	}
	box, err := b64.DecodeString(finish.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := openBox(kSeal, box)
	if err != nil {
		t.Fatal(err)
	}
	if len(plaintext) != ed25519.PublicKeySize+2*sha256.Size {
		t.Fatalf("agent sealed plaintext length %d", len(plaintext))
	}
	sessionKey, err := hkdfKey(shared, "session")
	if err != nil {
		t.Fatal(err)
	}
	d := &pairedTestDevice{
		priv:       priv,
		pub:        pub,
		id:         deviceIDForPublicKey(pub),
		name:       name,
		agentPub:   ed25519.PublicKey(append([]byte(nil), plaintext[:ed25519.PublicKeySize]...)),
		agentSPKI:  append([]byte(nil), plaintext[ed25519.PublicKeySize:ed25519.PublicKeySize+sha256.Size]...),
		agentCert:  append([]byte(nil), plaintext[ed25519.PublicKeySize+sha256.Size:]...),
		sessionKey: sessionKey,
	}
	return d
}

func startE2EAgent(t *testing.T, dir string) (webBase, wtBase string, svc *pairingService, store *deviceStore) {
	t.Helper()
	activeBackend = fakeBackend{}
	cm, err := newCertManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err = loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	configureE2EIdentity(store, "")
	t.Cleanup(func() { configureE2EIdentity(nil, "") })
	svc = newPairingService(dir, store, certManagerSPKIHash(cm), certManagerCertHash(cm))

	up := &webtransport.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wtMux := http.NewServeMux()
	svc.registerRoutes(wtMux)
	wtMux.HandleFunc("/wt", wtHandler(up, svc))
	wtSrv := &webtransport.Server{H3: &http3.Server{
		TLSConfig:  cm.TLSConfig(),
		QUICConfig: &quic.Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true},
		Handler:    wtMux,
	}}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go wtSrv.Serve(udpConn)

	webMux := http.NewServeMux()
	svc.registerRoutes(webMux)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := cm.TLSConfig()
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	tlsLn := tls.NewListener(tcp, tlsCfg)
	webSrv := &http.Server{Handler: webMux}
	go webSrv.Serve(tlsLn)

	t.Cleanup(func() {
		stateMu.Lock()
		teardown()
		stateMu.Unlock()
		webSrv.Close()
		wtSrv.Close()
		udpConn.Close()
	})
	return "https://" + tcp.Addr().String(), "https://" + udpConn.LocalAddr().String() + "/wt", svc, store
}

func insecureTestHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // test-only self-signed cert
}

func wtE2EClientForPairedDevice(t *testing.T, device *pairedTestDevice, suffix string) *e2eTestClient {
	t.Helper()
	client := newE2ETestClient(t, device.agentPub, device.sessionKey, "cs_pairing_"+suffix, "attempt_pairing_"+suffix)
	client.setLongTermIdentity(device.priv)
	return client
}

func TestPairingE2EAndRevocationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	webBase, wtBase, _, store := startE2EAgent(t, dir)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := insecureTestHTTPClient()
	device := pairTestDevice(t, client, webBase, code, "e2e client")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wtClient := wtE2EClientForPairedDevice(t, device, "first")
	sess, ctrl := dialWTE2E(t, wtBase, wtClient)
	serverAuth, err := readU32Frame(ctrl, e2eMaxHandshake+32)
	if err != nil {
		t.Fatalf("first e2e server auth: %v", err)
	}
	wtClient.verifyServerAuth(serverAuth)
	sess.CloseWithError(0, "")

	// Reconnecting uses the stored pairing session key and does not need a new code.
	wtClient = wtE2EClientForPairedDevice(t, device, "second")
	sess, ctrl = dialWTE2E(t, wtBase, wtClient)
	serverAuth, err = readU32Frame(ctrl, e2eMaxHandshake+32)
	if err != nil {
		t.Fatalf("second e2e server auth: %v", err)
	}
	wtClient.verifyServerAuth(serverAuth)
	sess.CloseWithError(0, "")

	removed, err := store.removeDevice(device.id)
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if !removed {
		t.Fatal("device was not present for revocation")
	}
	wtClient = wtE2EClientForPairedDevice(t, device, "revoked")
	sess, ctrl = dialWTE2E(t, wtBase, wtClient)
	defer sess.CloseWithError(0, "")
	_ = ctrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if serverAuth, err := readU32Frame(ctrl, e2eMaxHandshake+32); err == nil {
		t.Fatalf("revoked device received server-auth: %x", serverAuth)
	}
	_ = ctx
}

func TestUnpairImmediatelyEndsActiveStreamAndNoConnectFingerprintBanner(t *testing.T) {
	dir := t.TempDir()
	webBase, wtBase, _, store := startE2EAgent(t, dir)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := insecureTestHTTPClient()
	device := pairTestDevice(t, client, webBase, code, "streaming client")
	wtClient := wtE2EClientForPairedDevice(t, device, "stream")
	sess, ctrl := startSelectedWTSession(t, wtBase, wtClient)
	defer sess.CloseWithError(0, "")
	_ = ctrl.SetReadDeadline(time.Now().Add(5 * time.Second))

	msg := readWTControlJSON(t, ctrl, wtClient)
	if msg["type"] != "selected" {
		t.Fatalf("first control message = %v, want selected", msg)
	}
	msg = readWTControlJSON(t, ctrl, wtClient)
	if msg["type"] != "displays" {
		t.Fatalf("first pushed control message = %v, want displays (no fresh-pair certificate banner)", msg)
	}
	if err := writeU32Frame(ctrl, wtClient.sealControl([]byte(`{"type":"start","display_id":0}`))); err != nil {
		t.Fatal(err)
	}
	msg = readWTControlJSON(t, ctrl, wtClient)
	if msg["type"] != "started" {
		t.Fatalf("stream did not start: %v", msg)
	}
	if !streamActive() {
		t.Fatal("stream is not active before unpair")
	}

	if removed, err := store.removeDevice(device.id); err != nil || !removed {
		t.Fatalf("remove device: removed=%v err=%v", removed, err)
	}
	newPairingAuditWatcher(dir).poll(time.Now())
	deadline := time.Now().Add(2 * time.Second)
	for streamActive() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if streamActive() {
		t.Fatal("stream remained active after its device was unpaired")
	}
	if envelope, err := readU32Frame(ctrl, e2eMaxPlaintext+32); err == nil {
		t.Fatalf("control stream still open after unpair; unexpected envelope %x", envelope)
	}
}
