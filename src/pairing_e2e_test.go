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
	"net/url"
	"testing"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type pairedTestDevice struct {
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	id        string
	name      string
	agentPub  ed25519.PublicKey
	agentSPKI []byte
	agentCert []byte
}

func pairTestDevice(t *testing.T, client *http.Client, baseURL, code, name string) *pairedTestDevice {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
	d := &pairedTestDevice{
		priv:      priv,
		pub:       pub,
		id:        deviceIDForPublicKey(pub),
		name:      name,
		agentPub:  ed25519.PublicKey(append([]byte(nil), plaintext[:ed25519.PublicKeySize]...)),
		agentSPKI: append([]byte(nil), plaintext[ed25519.PublicKeySize:ed25519.PublicKeySize+sha256.Size]...),
		agentCert: append([]byte(nil), plaintext[ed25519.PublicKeySize+sha256.Size:]...),
	}
	return d
}

func authenticateTestDevice(t *testing.T, client *http.Client, baseURL string, d *pairedTestDevice) (string, int) {
	t.Helper()
	var ch authChallengeResponse
	rsp, raw := postJSON(t, client, baseURL+"/auth/v1/challenge", authChallengeRequest{DeviceID: d.id}, &ch)
	if rsp.StatusCode != http.StatusOK {
		return "", rsp.StatusCode
	}
	if rsp.TLS == nil || len(rsp.TLS.PeerCertificates) == 0 {
		t.Fatal("auth response missing TLS peer certificate")
	}
	spki := sha256.Sum256(rsp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	certHash := sha256.Sum256(rsp.TLS.PeerCertificates[0].Raw)
	if !bytes.Equal(spki[:], d.agentSPKI) || !bytes.Equal(certHash[:], d.agentCert) {
		t.Fatalf("agent certificate changed unexpectedly: got spki %x cert %x", spki, certHash)
	}
	nonce, err := b64.DecodeString(ch.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	agentSig, err := b64.DecodeString(ch.AgentSig)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(d.agentPub, authSignMessage(nonce, d.agentSPKI, d.agentCert), agentSig) {
		t.Fatalf("invalid agent signature in challenge: %s", raw)
	}
	sig := ed25519.Sign(d.priv, authSignMessage(nonce, d.agentSPKI, d.agentCert))
	var out authResponse
	rsp, raw = postJSON(t, client, baseURL+"/auth/v1/response", authResponseRequest{
		DeviceID: d.id,
		Sig:      b64.EncodeToString(sig),
	}, &out)
	if rsp.StatusCode != http.StatusOK {
		return "", rsp.StatusCode
	}
	if out.Ticket == "" {
		t.Fatalf("empty ticket in response %s", raw)
	}
	return out.Ticket, rsp.StatusCode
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
	svc = newPairingService(dir, store, certManagerSPKIHash(cm), certManagerCertHash(cm))

	up := &webtransport.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wtMux := http.NewServeMux()
	svc.registerRoutes(wtMux)
	wtMux.HandleFunc("/wt", wtHandler(up, cm, svc, ""))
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

func TestPairingAuthAndRevocationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	webBase, wtBase, _, store := startE2EAgent(t, dir)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := insecureTestHTTPClient()
	device := pairTestDevice(t, client, webBase, code, "e2e client")

	ticket, status := authenticateTestDevice(t, client, webBase, device)
	if status != http.StatusOK {
		t.Fatalf("auth status %d", status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rsp, sess, err := dial(t, ctx, wtBase+"?ticket="+url.QueryEscape(ticket), nil)
	if err != nil {
		t.Fatalf("ticketed WT dial: rsp=%v err=%v", rsp, err)
	}
	sess.CloseWithError(0, "")

	// Tickets are single-use.
	rsp, sess, err = dial(t, ctx, wtBase+"?ticket="+url.QueryEscape(ticket), nil)
	if err == nil {
		sess.CloseWithError(0, "")
		t.Fatal("reused ticket opened a second WT session")
	}
	if rsp == nil || rsp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused ticket: want 401, got rsp=%v err=%v", rsp, err)
	}

	// Reauthentication uses the stored device key and does not need a new code.
	ticket, status = authenticateTestDevice(t, client, webBase, device)
	if status != http.StatusOK {
		t.Fatalf("reauth status %d", status)
	}
	rsp, sess, err = dial(t, ctx, wtBase+"?ticket="+url.QueryEscape(ticket), nil)
	if err != nil {
		t.Fatalf("second ticketed WT dial: rsp=%v err=%v", rsp, err)
	}
	sess.CloseWithError(0, "")

	// A ticket issued before revocation is not a way around it.
	ticket, status = authenticateTestDevice(t, client, webBase, device)
	if status != http.StatusOK {
		t.Fatalf("pre-revocation reauth status %d", status)
	}
	removed, err := store.removeDevice(device.id)
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if !removed {
		t.Fatal("device was not present for revocation")
	}
	rsp, sess, err = dial(t, ctx, wtBase+"?ticket="+url.QueryEscape(ticket), nil)
	if err == nil {
		sess.CloseWithError(0, "")
		t.Fatal("revoked device's unused ticket opened a WT session")
	}
	if rsp == nil || rsp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device ticket: want 401, got rsp=%v err=%v", rsp, err)
	}
	_, status = authenticateTestDevice(t, client, webBase, device)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked device auth status %d, want 401", status)
	}
}
