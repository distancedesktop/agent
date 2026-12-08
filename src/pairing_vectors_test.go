package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type pairingVectorFile struct {
	Description        string `json:"description"`
	PasswordScalar     string `json:"password_scalar"`
	TranscriptFormat   string `json:"transcript_format"`
	SharedKeyFormat    string `json:"shared_key_format"`
	SealedFormat       string `json:"sealed_format"`
	Code               string `json:"code"`
	ClientRandom       string `json:"client_random_hex"`
	AgentRandom        string `json:"agent_random_hex"`
	ClientIdentitySeed string `json:"client_identity_seed_hex"`
	AgentIdentitySeed  string `json:"agent_identity_seed_hex"`
	ClientName         string `json:"client_name"`
	SessionID          string `json:"session_id"`
	PakeMsgA           string `json:"pake_msg_A"`
	PakeMsgB           string `json:"pake_msg_B"`
	SharedKeyK         string `json:"shared_key_K"`
	TranscriptSHA256   string `json:"transcript_sha256_hex"`
	KConfirm           string `json:"k_confirm"`
	KSeal              string `json:"k_seal"`
	ClientNonce        string `json:"client_nonce_hex"`
	AgentNonce         string `json:"agent_nonce_hex"`
	ClientPubkey       string `json:"client_pubkey"`
	AgentPubkey        string `json:"agent_pubkey"`
	AgentSPKIHash      string `json:"agent_tls_cert_spki_sha256_hex"`
	AgentCertHash      string `json:"agent_tls_cert_sha256_hex"`
	AuthNonce          string `json:"auth_nonce_hex"`
	AuthMessage        string `json:"auth_message_hex"`
	AgentAuthSig       string `json:"agent_auth_sig"`
	ClientAuthSig      string `json:"client_auth_sig"`
	ConfirmA           string `json:"confirm_A"`
	ConfirmB           string `json:"confirm_B"`
	SealedClient       string `json:"sealed_client"`
	SealedAgent        string `json:"sealed_agent"`
}

func fixedBytes(n int, start byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

const legacyAuthDomain = "distance-auth-v1"

func authSignMessage(nonce []byte) []byte {
	msg := make([]byte, 0, len(legacyAuthDomain)+len(nonce))
	msg = append(msg, legacyAuthDomain...)
	msg = append(msg, nonce...)
	return msg
}

func computePairingVector(t *testing.T) pairingVectorFile {
	t.Helper()
	clientRandom := fixedBytes(64, 0x10)
	agentRandom := fixedBytes(64, 0x70)
	clientSeed := fixedBytes(32, 0x20)
	agentSeed := fixedBytes(32, 0x40)
	clientNonce := fixedBytes(12, 0xa0)
	agentNonce := fixedBytes(12, 0xb0)
	spki := fixedBytes(32, 0xc0)
	certHash := fixedBytes(32, 0xd0)
	authNonce := fixedBytes(32, 0xe0)
	clientPriv := ed25519.NewKeyFromSeed(clientSeed)
	agentPriv := ed25519.NewKeyFromSeed(agentSeed)
	clientPub := clientPriv.Public().(ed25519.PublicKey)
	agentPub := agentPriv.Public().(ed25519.PublicKey)
	name := "Vector Client"
	sessionID := "AAECAwQFBgcICQoLDA0ODw"

	client, msgA, err := newSPAKE2("123456", spakeSideClient, bytes.NewReader(clientRandom))
	if err != nil {
		t.Fatal(err)
	}
	agent, msgB, err := newSPAKE2("123456", spakeSideAgent, bytes.NewReader(agentRandom))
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
		t.Fatal("vector sides disagree")
	}
	kc, err := hkdfKey(ka, "confirm")
	if err != nil {
		t.Fatal(err)
	}
	ks, err := hkdfKey(ka, "seal")
	if err != nil {
		t.Fatal(err)
	}
	transcript := pairingTranscript(msgA, name, sessionID, msgB)
	confirmA := confirmationMAC(kc, "A", transcript)
	confirmB := confirmationMAC(kc, "B", transcript)
	clientPlaintext := append(append([]byte(nil), clientPub...), []byte(name)...)
	agentPlaintext := append(append(append([]byte(nil), agentPub...), spki...), certHash...)
	sealedClient, err := sealBoxWithNonce(ks, clientNonce, clientPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	sealedAgent, err := sealBoxWithNonce(ks, agentNonce, agentPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	authMessage := authSignMessage(authNonce)
	agentAuthSig := ed25519.Sign(agentPriv, authMessage)
	clientAuthSig := ed25519.Sign(clientPriv, authMessage)

	return pairingVectorFile{
		Description:        "distance-pair-v1 SPAKE2-edwards25519 interop vector",
		PasswordScalar:     "w = ed25519 scalar from SHA-512(\"distance-pair-v1-password\\0\" || ASCII code), interpreted little-endian and reduced modulo the group order",
		TranscriptFormat:   "SHA-256 of uint64-le length-prefixed fields: distance-client, distance-agent, pake_msg_A, client_name, pake_msg_B, session_id",
		SharedKeyFormat:    "compressed edwards25519 shared point K after cofactor multiplication, used directly as HKDF input",
		SealedFormat:       "base64url(nonce || AES-256-GCM ciphertext || tag), nonce 12 bytes",
		Code:               "123456",
		ClientRandom:       hex.EncodeToString(clientRandom),
		AgentRandom:        hex.EncodeToString(agentRandom),
		ClientIdentitySeed: hex.EncodeToString(clientSeed),
		AgentIdentitySeed:  hex.EncodeToString(agentSeed),
		ClientName:         name,
		SessionID:          sessionID,
		PakeMsgA:           b64.EncodeToString(msgA),
		PakeMsgB:           b64.EncodeToString(msgB),
		SharedKeyK:         b64.EncodeToString(ka),
		TranscriptSHA256:   hex.EncodeToString(transcript[:]),
		KConfirm:           b64.EncodeToString(kc),
		KSeal:              b64.EncodeToString(ks),
		ClientNonce:        hex.EncodeToString(clientNonce),
		AgentNonce:         hex.EncodeToString(agentNonce),
		ClientPubkey:       b64.EncodeToString(clientPub),
		AgentPubkey:        b64.EncodeToString(agentPub),
		AgentSPKIHash:      hex.EncodeToString(spki),
		AgentCertHash:      hex.EncodeToString(certHash),
		AuthNonce:          hex.EncodeToString(authNonce),
		AuthMessage:        hex.EncodeToString(authMessage),
		AgentAuthSig:       b64.EncodeToString(agentAuthSig),
		ClientAuthSig:      b64.EncodeToString(clientAuthSig),
		ConfirmA:           b64.EncodeToString(confirmA),
		ConfirmB:           b64.EncodeToString(confirmB),
		SealedClient:       b64.EncodeToString(sealedClient),
		SealedAgent:        b64.EncodeToString(sealedAgent),
	}
}

func TestPairingInteropVector(t *testing.T) {
	got := computePairingVector(t)
	path := filepath.Join("..", "testdata", "pairing_vectors.json")
	if os.Getenv("UPDATE_PAIRING_VECTORS") == "1" {
		data, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want pairingVectorFile
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if want != got {
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("pairing vector mismatch\nwant:\n%s\ngot:\n%s", wantJSON, gotJSON)
	}
}
