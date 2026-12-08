package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"golang.org/x/crypto/curve25519"
)

type e2eVectorFile struct {
	X25519ClientPrivate string            `json:"x25519_client_private"`
	X25519ClientPublic  string            `json:"x25519_client_public"`
	X25519ServerPrivate string            `json:"x25519_server_private"`
	X25519ServerPublic  string            `json:"x25519_server_public"`
	X25519Shared        string            `json:"x25519_shared"`
	Ed25519ClientSeed   string            `json:"ed25519_client_seed"`
	Ed25519ClientPublic string            `json:"ed25519_client_public"`
	ClientDeviceID      string            `json:"client_device_id"`
	Ed25519AgentSeed    string            `json:"ed25519_agent_seed"`
	Ed25519AgentPublic  string            `json:"ed25519_agent_public"`
	AgentDeviceID       string            `json:"agent_device_id"`
	PairingSessionKey   string            `json:"pairing_session_key"`
	ClientHello         string            `json:"client_hello"`
	ServerHello         string            `json:"server_hello"`
	TranscriptHash      string            `json:"transcript_hash"`
	LaneKeys            map[string]string `json:"lane_keys"`
	ClientAuthJSON      string            `json:"client_auth_json"`
	ClientAuthEnvelope  string            `json:"client_auth_envelope"`
	ServerAuthJSON      string            `json:"server_auth_json"`
	ServerAuthEnvelope  string            `json:"server_auth_envelope"`
	ControlRecord       struct {
		Payload  string `json:"payload"`
		Lane     uint32 `json:"lane"`
		Counter  uint64 `json:"counter"`
		Nonce    string `json:"nonce"`
		Envelope string `json:"envelope"`
	} `json:"control_record"`
	VideoRecord struct {
		Payload  string `json:"payload"`
		Lane     uint32 `json:"lane"`
		Counter  uint64 `json:"counter"`
		Nonce    string `json:"nonce"`
		Envelope string `json:"envelope"`
	} `json:"video_record"`
	VideoFragments []struct {
		FrameID       uint32 `json:"frame_id"`
		FragmentIndex uint16 `json:"fragment_index"`
		FragmentCount uint16 `json:"fragment_count"`
		Counter       uint64 `json:"counter"`
		Payload       string `json:"payload"`
		Envelope      string `json:"envelope"`
	} `json:"video_fragments"`
	WrongTranscriptAuth struct {
		JSON           string `json:"json"`
		Envelope       string `json:"envelope"`
		TranscriptHash string `json:"transcript_hash"`
	} `json:"wrong_transcript_auth"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func loadE2EVectors(t *testing.T) e2eVectorFile {
	t.Helper()
	data, err := os.ReadFile("../testdata/e2e_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v e2eVectorFile
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestE2EInteropVectors(t *testing.T) {
	v := loadE2EVectors(t)
	clientPriv := mustHex(t, v.X25519ClientPrivate)
	clientPub := mustHex(t, v.X25519ClientPublic)
	serverPriv := mustHex(t, v.X25519ServerPrivate)
	serverPub := mustHex(t, v.X25519ServerPublic)
	wantShared := mustHex(t, v.X25519Shared)
	pairingKey := mustHex(t, v.PairingSessionKey)

	gotClientPub, err := curve25519.X25519(clientPriv, curve25519.Basepoint)
	if err != nil || !bytes.Equal(gotClientPub, clientPub) {
		t.Fatalf("client x25519 public mismatch: %x err=%v", gotClientPub, err)
	}
	gotServerPub, err := curve25519.X25519(serverPriv, curve25519.Basepoint)
	if err != nil || !bytes.Equal(gotServerPub, serverPub) {
		t.Fatalf("server x25519 public mismatch: %x err=%v", gotServerPub, err)
	}
	shared, err := curve25519.X25519(serverPriv, clientPub)
	if err != nil || !bytes.Equal(shared, wantShared) {
		t.Fatalf("x25519 shared mismatch: %x err=%v", shared, err)
	}

	transcript := transcriptHashFor([]byte(v.ClientHello), []byte(v.ServerHello))
	if hex.EncodeToString(transcript[:]) != v.TranscriptHash {
		t.Fatalf("transcript hash got %x want %s", transcript, v.TranscriptHash)
	}
	keys, err := deriveE2EKeys(transcript, shared, pairingKey)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise derivation independently by decrypting the published envelopes.
	if got := e2eNonce(v.ControlRecord.Lane, v.ControlRecord.Counter); hex.EncodeToString(got) != v.ControlRecord.Nonce {
		t.Fatalf("control nonce got %x want %s", got, v.ControlRecord.Nonce)
	}
	kind, payload, err := e2eOpen(keys.controlC2A, v.ControlRecord.Lane, v.ControlRecord.Counter, mustHex(t, v.ControlRecord.Envelope))
	if err != nil {
		t.Fatalf("open control vector: %v", err)
	}
	if kind != e2eKindControl || string(payload) != v.ControlRecord.Payload {
		t.Fatalf("control vector kind=%d payload=%q", kind, payload)
	}

	if got := e2eNonce(v.VideoRecord.Lane, v.VideoRecord.Counter); hex.EncodeToString(got) != v.VideoRecord.Nonce {
		t.Fatalf("video nonce got %x want %s", got, v.VideoRecord.Nonce)
	}
	kind, payload, err = e2eOpen(keys.videoA2C, v.VideoRecord.Lane, v.VideoRecord.Counter, mustHex(t, v.VideoRecord.Envelope))
	if err != nil {
		t.Fatalf("open video vector: %v", err)
	}
	if kind != e2eKindVideo || hex.EncodeToString(payload) != v.VideoRecord.Payload {
		t.Fatalf("video vector kind=%d payload=%x", kind, payload)
	}

	// Feed the two unreliable video fragments out of order. Both must verify;
	// replay state advances only after tag verification, and a duplicate is rejected.
	replay := newReplayWindow()
	second := mustHex(t, v.VideoFragments[1].Envelope)
	first := mustHex(t, v.VideoFragments[0].Envelope)
	kind, payload, counter, err := e2eOpenUnreliable(keys.videoA2C, e2eLaneVideo, second, replay)
	if err != nil || kind != e2eKindVideoFragment || counter != 2 {
		t.Fatalf("open reordered fragment 2 kind=%d counter=%d err=%v", kind, counter, err)
	}
	if hex.EncodeToString(payload) != v.VideoFragments[1].Payload {
		t.Fatalf("fragment 2 payload mismatch")
	}
	kind, payload, counter, err = e2eOpenUnreliable(keys.videoA2C, e2eLaneVideo, first, replay)
	if err != nil || kind != e2eKindVideoFragment || counter != 1 {
		t.Fatalf("open reordered fragment 1 kind=%d counter=%d err=%v", kind, counter, err)
	}
	if hex.EncodeToString(payload) != v.VideoFragments[0].Payload {
		t.Fatalf("fragment 1 payload mismatch")
	}
	if _, _, _, err = e2eOpenUnreliable(keys.videoA2C, e2eLaneVideo, first, replay); err == nil {
		t.Fatal("duplicate unreliable fragment accepted")
	}
}

func TestE2EAuthenticationVectors(t *testing.T) {
	v := loadE2EVectors(t)
	serverPriv := mustHex(t, v.X25519ServerPrivate)
	pairingKey := mustHex(t, v.PairingSessionKey)
	clientPub := ed25519.PublicKey(mustHex(t, v.Ed25519ClientPublic))
	agentSeed := mustHex(t, v.Ed25519AgentSeed)
	e2eAgentPrivateKey = ed25519.NewKeyFromSeed(agentSeed)
	transcript := transcriptHashFor([]byte(v.ClientHello), []byte(v.ServerHello))
	hs := &e2eServerHandshake{
		Transcript:  transcript,
		SessionKeys: [][]byte{pairingKey},
		ClientPub:   clientPub,
		DeviceOK:    true,
	}
	if err := json.Unmarshal([]byte(v.ClientHello), &hs.ClientHello); err != nil {
		t.Fatal(err)
	}

	keys, serverAuth, err := authenticateE2EClient(hs, serverPriv, mustHex(t, v.ClientAuthEnvelope))
	if err != nil {
		t.Fatalf("valid client-auth rejected: %v", err)
	}
	if keys == nil {
		t.Fatal("nil keys after authentication")
	}
	if hex.EncodeToString(serverAuth) != v.ServerAuthEnvelope {
		t.Fatalf("server-auth envelope mismatch\ngot  %x\nwant %s", serverAuth, v.ServerAuthEnvelope)
	}

	if _, _, err := authenticateE2EClient(hs, serverPriv, mustHex(t, v.WrongTranscriptAuth.Envelope)); err == nil {
		t.Fatal("wrong-transcript client-auth accepted")
	}

	unknown := &e2eServerHandshake{Transcript: transcript, DeviceOK: false}
	if _, _, err := authenticateE2EClient(unknown, serverPriv, mustHex(t, v.ClientAuthEnvelope)); err == nil {
		t.Fatal("unknown-device client-auth accepted")
	}
}

func TestE2EVideoFragmenterVectorShape(t *testing.T) {
	v := loadE2EVectors(t)
	if len(v.VideoFragments) != 2 {
		t.Fatalf("vector fragment count %d", len(v.VideoFragments))
	}
	for _, frag := range v.VideoFragments {
		payload := mustHex(t, frag.Payload)
		if len(payload)-21 > e2eVideoFragmentPayloadMax {
			t.Fatalf("fragment payload too large: %d", len(payload)-21)
		}
		if len(payload) < 21 {
			t.Fatalf("fragment payload too short: %d", len(payload))
		}
	}
}

func TestE2ERejectsLowOrderX25519PublicKey(t *testing.T) {
	priv, _, err := x25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	hs := &e2eServerHandshake{
		ClientHello: e2eClientHello{X25519Client: e2eB64.EncodeToString(make([]byte, 32))},
		SessionKeys: [][]byte{make([]byte, 32)},
		ClientPub:   ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)),
		DeviceOK:    true,
	}
	if _, _, err := authenticateE2EClient(hs, priv, make([]byte, 64)); !errors.Is(err, errE2EAuthentication) {
		t.Fatalf("low-order x25519 public key err=%v", err)
	}
}
