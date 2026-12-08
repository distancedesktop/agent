package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// e2eTestClient is a protocol-correct client-side test implementation of
// distance-e2e-v1. It is intentionally independent from the agent transport.
type e2eTestClient struct {
	t               *testing.T
	deviceID        string
	clientPriv      ed25519.PrivateKey
	clientPub       ed25519.PublicKey
	agentPub        ed25519.PublicKey
	pairingKey      []byte
	xpriv           []byte
	xpub            []byte
	clientHelloRaw  []byte
	serverHelloRaw  []byte
	transcript      [32]byte
	keys            *e2eKeys
	controlSend     uint64
	controlRecv     uint64
	videoRecv       uint64
	unreliableVideo *replayWindow
}

func newE2ETestClient(t *testing.T, agentPub ed25519.PublicKey, pairingKey []byte, clientSessionID, attemptID string) *e2eTestClient {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xpriv, xpub, err := x25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	c := &e2eTestClient{
		t:               t,
		clientPriv:      priv,
		clientPub:       pub,
		agentPub:        agentPub,
		pairingKey:      append([]byte(nil), pairingKey...),
		xpriv:           xpriv,
		xpub:            xpub,
		unreliableVideo: newReplayWindow(),
	}
	c.deviceID = deviceIDForPublicKey(pub)
	nonce, err := randomBytes(16)
	if err != nil {
		t.Fatal(err)
	}
	hello := e2eClientHello{
		Type:            "client-hello",
		Version:         e2eVersion,
		DeviceID:        c.deviceID,
		HostID:          "",
		ClientSessionID: clientSessionID,
		AttemptID:       attemptID,
		ClientNonce:     e2eB64.EncodeToString(nonce),
		X25519Client:    e2eB64.EncodeToString(xpub),
	}
	c.clientHelloRaw, err = json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *e2eTestClient) finishHandshake(serverHelloRaw []byte) []byte {
	c.t.Helper()
	c.serverHelloRaw = append([]byte(nil), serverHelloRaw...)
	var serverHello e2eServerHello
	if err := json.Unmarshal(serverHelloRaw, &serverHello); err != nil {
		c.t.Fatalf("server hello decode: %v", err)
	}
	if serverHello.Type != "server-hello" || serverHello.Version != e2eVersion {
		c.t.Fatalf("bad server hello: %+v", serverHello)
	}
	serverX, err := decodeRawURLField(serverHello.X25519Server, 32)
	if err != nil {
		c.t.Fatal(err)
	}
	shared, err := curve25519.X25519(c.xpriv, serverX)
	if err != nil {
		c.t.Fatal(err)
	}
	c.transcript = transcriptHashFor(c.clientHelloRaw, c.serverHelloRaw)
	c.keys, err = deriveE2EKeys(c.transcript, shared, c.pairingKey)
	if err != nil {
		c.t.Fatal(err)
	}
	sig := ed25519.Sign(c.clientPriv, append([]byte("distance-e2e-client-auth-v1"), c.transcript[:]...))
	auth, err := json.Marshal(e2eAuthMessage{
		Type:           "client-auth",
		TranscriptHash: hex.EncodeToString(c.transcript[:]),
		Sig:            e2eB64.EncodeToString(sig),
	})
	if err != nil {
		c.t.Fatal(err)
	}
	envelope, err := e2eSeal(c.keys.controlC2A, e2eLaneControl, 0, e2eKindControl, auth)
	if err != nil {
		c.t.Fatal(err)
	}
	c.controlSend = 1
	return envelope
}

func (c *e2eTestClient) verifyServerAuth(envelope []byte) {
	c.t.Helper()
	kind, payload, err := e2eOpen(c.keys.controlA2C, e2eLaneControl, 0, envelope)
	if err != nil {
		c.t.Fatalf("server-auth decrypt: %v", err)
	}
	if kind != e2eKindControl {
		c.t.Fatalf("server-auth kind %d", kind)
	}
	var auth e2eAuthMessage
	if err := json.Unmarshal(payload, &auth); err != nil {
		c.t.Fatal(err)
	}
	if auth.Type != "server-auth" || auth.TranscriptHash != hex.EncodeToString(c.transcript[:]) {
		c.t.Fatalf("bad server-auth: %s", payload)
	}
	sig, err := decodeRawURLField(auth.Sig, ed25519.SignatureSize)
	if err != nil {
		c.t.Fatal(err)
	}
	if !ed25519.Verify(c.agentPub, append([]byte("distance-e2e-server-auth-v1"), c.transcript[:]...), sig) {
		c.t.Fatal("server-auth signature invalid")
	}
	c.controlRecv = 1
}

func (c *e2eTestClient) selectionPayload() []byte {
	c.t.Helper()
	var hello e2eClientHello
	if err := json.Unmarshal(c.clientHelloRaw, &hello); err != nil {
		c.t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]string{
		"type":              "select-attempt",
		"client_session_id": hello.ClientSessionID,
		"attempt_id":        hello.AttemptID,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	return payload
}

func (c *e2eTestClient) sealControl(payload []byte) []byte {
	c.t.Helper()
	env, err := e2eSeal(c.keys.controlC2A, e2eLaneControl, c.controlSend, e2eKindControl, payload)
	if err != nil {
		c.t.Fatal(err)
	}
	c.controlSend++
	return env
}

func (c *e2eTestClient) openControl(envelope []byte) []byte {
	c.t.Helper()
	kind, payload, err := e2eOpen(c.keys.controlA2C, e2eLaneControl, c.controlRecv, envelope)
	if err != nil {
		c.t.Fatalf("open control: %v", err)
	}
	c.controlRecv++
	if kind != e2eKindControl {
		c.t.Fatalf("control kind %d", kind)
	}
	return payload
}

func (c *e2eTestClient) openVideo(envelope []byte) []byte {
	c.t.Helper()
	kind, payload, err := e2eOpen(c.keys.videoA2C, e2eLaneVideo, c.videoRecv, envelope)
	if err != nil {
		c.t.Fatalf("open video: %v", err)
	}
	c.videoRecv++
	if kind != e2eKindVideo {
		c.t.Fatalf("video kind %d", kind)
	}
	return payload
}

func (c *e2eTestClient) setLongTermIdentity(priv ed25519.PrivateKey) {
	c.t.Helper()
	c.clientPriv = priv
	c.clientPub = priv.Public().(ed25519.PublicKey)
	c.deviceID = deviceIDForPublicKey(c.clientPub)
	var hello e2eClientHello
	if err := json.Unmarshal(c.clientHelloRaw, &hello); err != nil {
		c.t.Fatal(err)
	}
	hello.DeviceID = c.deviceID
	var err error
	c.clientHelloRaw, err = json.Marshal(hello)
	if err != nil {
		c.t.Fatal(err)
	}
}

func setE2ETestHostID(t *testing.T, c *e2eTestClient, hostID string) {
	t.Helper()
	var hello e2eClientHello
	if err := json.Unmarshal(c.clientHelloRaw, &hello); err != nil {
		t.Fatal(err)
	}
	hello.HostID = hostID
	var err error
	c.clientHelloRaw, err = json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
}

func addE2ETestDevice(t *testing.T, store *deviceStore, client *e2eTestClient) {
	t.Helper()
	if _, err := store.addDeviceWithSessionKey(client.clientPub, "e2e test", client.pairingKey); err != nil {
		t.Fatal(err)
	}
}

func makeE2ETestStore(t *testing.T) (*deviceStore, ed25519.PublicKey) {
	t.Helper()
	store, err := loadOrCreateDeviceStore(deviceStorePath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	configureE2EIdentity(store, "")
	t.Cleanup(func() { configureE2EIdentity(nil, "") })
	return store, store.pub
}

func readWSBinaryEnvelope(t *testing.T, read func() (int, []byte, error)) []byte {
	t.Helper()
	typ, data, err := read()
	if err != nil {
		t.Fatal(err)
	}
	if typ != 2 { // websocket.MessageBinary; tests do not need the package constant here
		t.Fatalf("websocket message type %d, want binary", typ)
	}
	return data
}

var errTestProtocol = errors.New("test protocol error")

func writeWTFrameForTest(w io.Writer, payload []byte) error {
	return writeU32Frame(w, payload)
}
