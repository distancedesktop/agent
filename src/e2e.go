package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	e2eVersion       = "distance-e2e-v1"
	e2eAESBlockLimit = uint64(1) << 34

	e2eLaneControl = uint32(0)
	e2eLaneVideo   = uint32(1)

	e2eKindControl       = byte(1)
	e2eKindVideo         = byte(2)
	e2eKindVideoFragment = byte(3)
	e2eKindEndOfLane     = byte(4)

	e2eMaxHandshake = 4096
	e2eMaxPlaintext = 4 << 20
	e2eCounterLimit = 1 << 24
)

var e2eB64 = base64.RawURLEncoding

type e2eClientHello struct {
	Type            string `json:"type"`
	Version         string `json:"version"`
	DeviceID        string `json:"device_id"`
	HostID          string `json:"host_id"`
	ClientSessionID string `json:"client_session_id"`
	AttemptID       string `json:"attempt_id"`
	ClientNonce     string `json:"client_nonce"`
	X25519Client    string `json:"x25519_client"`
}

type e2eServerHello struct {
	Type            string `json:"type"`
	Version         string `json:"version"`
	AgentDeviceID   string `json:"agent_device_id"`
	HostID          string `json:"host_id"`
	ClientSessionID string `json:"client_session_id"`
	AttemptID       string `json:"attempt_id"`
	ServerNonce     string `json:"server_nonce"`
	X25519Server    string `json:"x25519_server"`
}

type e2eAuthMessage struct {
	Type           string `json:"type"`
	TranscriptHash string `json:"transcript_hash"`
	Sig            string `json:"sig"`
}

func e2eNonce(lane uint32, counter uint64) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out[:4], lane)
	binary.BigEndian.PutUint64(out[4:], counter)
	return out
}

func e2eAssociatedData(lane uint32, counter uint64) []byte {
	out := make([]byte, 0, len("distance-e2e-record-v1")+12)
	out = append(out, "distance-e2e-record-v1"...)
	var tmp [12]byte
	binary.BigEndian.PutUint32(tmp[:4], lane)
	binary.BigEndian.PutUint64(tmp[4:], counter)
	return append(out, tmp[:]...)
}

func e2eAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("e2e lane key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func hkdfExpand32(prk []byte, info string) ([]byte, error) {
	out := make([]byte, 32)
	_, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte(info)), out)
	return out, err
}

// e2eKeys contains the three lane keys defined by distance-e2e-v1.
type e2eKeys struct {
	controlC2A cipher.AEAD
	controlA2C cipher.AEAD
	videoA2C   cipher.AEAD
}

func deriveE2EKeys(transcriptHash [32]byte, x25519Shared, pairingSessionKey []byte) (*e2eKeys, error) {
	if len(x25519Shared) != 32 || len(pairingSessionKey) != 32 {
		return nil, errors.New("invalid e2e secret length")
	}
	ikm := make([]byte, 0, 64)
	ikm = append(ikm, x25519Shared...)
	ikm = append(ikm, pairingSessionKey...)
	prk := hkdf.Extract(sha256.New, ikm, transcriptHash[:])
	derive := func(info string) (cipher.AEAD, error) {
		key, err := hkdfExpand32(prk, info)
		if err != nil {
			return nil, err
		}
		return e2eAEAD(key)
	}
	var err error
	keys := &e2eKeys{}
	if keys.controlC2A, err = derive("distance-e2e-v1/control/client-to-agent"); err != nil {
		return nil, err
	}
	if keys.controlA2C, err = derive("distance-e2e-v1/control/agent-to-client"); err != nil {
		return nil, err
	}
	if keys.videoA2C, err = derive("distance-e2e-v1/video/agent-to-client"); err != nil {
		return nil, err
	}
	return keys, nil
}

func e2eSeal(aead cipher.AEAD, lane uint32, counter uint64, kind byte, payload []byte) ([]byte, error) {
	if counter >= e2eCounterLimit {
		return nil, errors.New("e2e lane counter limit reached")
	}
	if len(payload)+1 > e2eMaxPlaintext {
		return nil, errors.New("e2e plaintext too large")
	}
	plaintext := make([]byte, 0, len(payload)+1)
	plaintext = append(plaintext, kind)
	plaintext = append(plaintext, payload...)
	nonce := e2eNonce(lane, counter)
	sealed := aead.Seal(nil, nonce, plaintext, e2eAssociatedData(lane, counter))
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

func e2eOpen(aead cipher.AEAD, wantLane uint32, counter uint64, envelope []byte) (byte, []byte, error) {
	if len(envelope) < 12+aead.Overhead()+1 {
		return 0, nil, errors.New("e2e envelope too short")
	}
	if len(envelope) > 12+aead.Overhead()+1+e2eMaxPlaintext {
		return 0, nil, errors.New("e2e envelope too large")
	}
	if gotLane := binary.BigEndian.Uint32(envelope[:4]); gotLane != wantLane {
		return 0, nil, fmt.Errorf("e2e lane mismatch: got %d want %d", gotLane, wantLane)
	}
	if gotCounter := binary.BigEndian.Uint64(envelope[4:12]); gotCounter != counter {
		return 0, nil, fmt.Errorf("e2e counter mismatch: got %d want %d", gotCounter, counter)
	}
	plaintext, err := aead.Open(nil, envelope[:12], envelope[12:], e2eAssociatedData(wantLane, counter))
	if err != nil {
		return 0, nil, err
	}
	if len(plaintext) == 0 {
		return 0, nil, errors.New("e2e plaintext missing kind")
	}
	return plaintext[0], plaintext[1:], nil
}

// replayWindow tracks sequence numbers for unreliable unordered lanes. It
// implements the minimum 1024-position sliding window required by the spec.
type replayWindow struct {
	base   uint64 // next sequence number when no packet has been accepted
	bitmap uint64 // lower bits are the last 64 positions; used as a bitmap for windowed mode
	seen   map[uint64]struct{}
	init   bool
	max    uint64
}

func newReplayWindow() *replayWindow {
	return &replayWindow{seen: map[uint64]struct{}{}}
}

func (w *replayWindow) check(counter uint64) bool {
	if !w.init {
		return true
	}
	if counter > w.max {
		return true
	}
	if w.max-counter >= 1024 {
		return false
	}
	_, dup := w.seen[counter]
	return !dup
}

func (w *replayWindow) advance(counter uint64) {
	if !w.init {
		w.init = true
		w.max = counter
		w.seen[counter] = struct{}{}
		return
	}
	if counter > w.max {
		// Discard entries now behind the 1024-position sliding window. The map
		// representation keeps this correct for arbitrarily large loss gaps.
		if counter >= 1024 {
			min := counter - 1023
			for seq := range w.seen {
				if seq < min {
					delete(w.seen, seq)
				}
			}
		}
		w.max = counter
	}
	w.seen[counter] = struct{}{}
}

func e2eOpenUnreliable(aead cipher.AEAD, lane uint32, envelope []byte, window *replayWindow) (byte, []byte, uint64, error) {
	if len(envelope) < 12+aead.Overhead()+1 {
		return 0, nil, 0, errors.New("e2e envelope too short")
	}
	if len(envelope) > 12+aead.Overhead()+1+e2eMaxPlaintext {
		return 0, nil, 0, errors.New("e2e envelope too large")
	}
	if gotLane := binary.BigEndian.Uint32(envelope[:4]); gotLane != lane {
		return 0, nil, 0, fmt.Errorf("e2e lane mismatch: got %d want %d", gotLane, lane)
	}
	counter := binary.BigEndian.Uint64(envelope[4:12])
	if !window.check(counter) {
		return 0, nil, 0, errors.New("e2e replay or sequence behind window")
	}
	plaintext, err := aead.Open(nil, envelope[:12], envelope[12:], e2eAssociatedData(lane, counter))
	if err != nil {
		return 0, nil, 0, err
	}
	window.advance(counter)
	if len(plaintext) == 0 {
		return 0, nil, 0, errors.New("e2e plaintext missing kind")
	}
	return plaintext[0], plaintext[1:], counter, nil
}

type e2eServerHandshake struct {
	ClientHello e2eClientHello
	Transcript  [32]byte
	SessionKeys [][]byte
	ClientPub   ed25519.PublicKey
	DeviceOK    bool
}

func decodeRawURLField(value string, wantLen int) ([]byte, error) {
	b, err := e2eB64.DecodeString(value)
	if err != nil || len(b) != wantLen {
		return nil, errors.New("invalid base64url field")
	}
	return b, nil
}

func validateE2EClientHello(hello *e2eClientHello, rawLen int) error {
	if hello.Type != "client-hello" || hello.Version != e2eVersion {
		return errors.New("unsupported e2e client hello")
	}
	if rawLen > e2eMaxHandshake || hello.DeviceID == "" || hello.ClientSessionID == "" || hello.AttemptID == "" {
		return errors.New("invalid e2e client hello")
	}
	if len(hello.DeviceID) != 32 || hello.DeviceID != strings.ToLower(hello.DeviceID) {
		return errors.New("invalid e2e device id")
	}
	if decoded, err := hex.DecodeString(hello.DeviceID); err != nil || len(decoded) != 16 {
		return errors.New("invalid e2e device id")
	}
	if _, err := decodeRawURLField(hello.ClientNonce, 16); err != nil {
		return err
	}
	if _, err := decodeRawURLField(hello.X25519Client, 32); err != nil {
		return err
	}
	return nil
}

func transcriptHashFor(clientHelloRaw, serverHelloRaw []byte) [32]byte {
	h := sha256.New()
	var lenbuf [4]byte
	binary.BigEndian.PutUint32(lenbuf[:], uint32(len(clientHelloRaw)))
	h.Write(lenbuf[:])
	h.Write(clientHelloRaw)
	binary.BigEndian.PutUint32(lenbuf[:], uint32(len(serverHelloRaw)))
	h.Write(lenbuf[:])
	h.Write(serverHelloRaw)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func x25519Keypair() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, priv); err != nil {
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

func validHostIDForPath(helloHostID, enrolledHostID string, direct bool) bool {
	if helloHostID == "" {
		return direct
	}
	return enrolledHostID != "" && helloHostID == enrolledHostID
}

// prepareE2EServerHello validates a client hello and produces the exact
// server-hello payload. Unknown and revoked devices deliberately receive a
// well-formed hello; authorization failure is deferred until client-auth.
func prepareE2EServerHello(clientHelloRaw []byte, store *deviceStore, enrolledHostID string, direct bool) ([]byte, *e2eServerHandshake, []byte, []byte, error) {
	var hello e2eClientHello
	if err := json.Unmarshal(clientHelloRaw, &hello); err != nil {
		return nil, nil, nil, nil, errors.New("invalid e2e client hello")
	}
	if err := validateE2EClientHello(&hello, len(clientHelloRaw)); err != nil {
		return nil, nil, nil, nil, err
	}

	hs := &e2eServerHandshake{ClientHello: hello}
	devicePub, deviceOK := ed25519.PublicKey(nil), false
	var keys [][]byte
	if store != nil && validHostIDForPath(hello.HostID, enrolledHostID, direct) {
		if _, pub, ok, err := store.lookupDevice(hello.DeviceID); err == nil && ok {
			devicePub, deviceOK = pub, true
			if svcKeys, ok := sessionKeysFromStore(store, hello.DeviceID); ok {
				keys = svcKeys
			}
		}
	}
	hs.SessionKeys = keys
	hs.ClientPub = devicePub
	hs.DeviceOK = deviceOK

	priv, pub, err := x25519Keypair()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serverNonce, err := randomBytes(16)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serverHello := e2eServerHello{
		Type:            "server-hello",
		Version:         e2eVersion,
		AgentDeviceID:   store.deviceID(),
		HostID:          enrolledHostID,
		ClientSessionID: hello.ClientSessionID,
		AttemptID:       hello.AttemptID,
		ServerNonce:     e2eB64.EncodeToString(serverNonce),
		X25519Server:    e2eB64.EncodeToString(pub),
	}
	serverHelloRaw, err := json.Marshal(serverHello)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	hs.Transcript = transcriptHashFor(clientHelloRaw, serverHelloRaw)
	return serverHelloRaw, hs, priv, serverNonce, nil
}

// sessionKeysFromStore is a store-level helper kept separate from pairingService
// so the e2e handshake can use pairing session keys without constructing HTTP state.
func sessionKeysFromStore(store *deviceStore, deviceID string) ([][]byte, bool) {
	d, _, ok, err := store.lookupDevice(deviceID)
	if err != nil || !ok {
		return nil, false
	}
	encoded := append([]string(nil), d.SessionKeys...)
	if d.SessionKey != "" && !stringSliceContains(encoded, d.SessionKey) {
		encoded = append([]string{d.SessionKey}, encoded...)
	}
	keys := make([][]byte, 0, len(encoded))
	seen := map[string]struct{}{}
	for _, value := range encoded {
		key, err := b64.DecodeString(value)
		if err != nil || len(key) != 32 {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		keys = append(keys, key)
	}
	return keys, len(keys) > 0
}

var errE2EAuthentication = errors.New("e2e authentication failed")

// authenticateE2EClient verifies the first encrypted control record and, only
// after successful verification, produces the first encrypted server-auth
// record. Trying every pairing instance key preserves the existing multi-address
// pairing behavior without revealing which one matched before authentication.
func authenticateE2EClient(hs *e2eServerHandshake, serverPriv, envelope []byte) (*e2eKeys, []byte, error) {
	if hs == nil || !hs.DeviceOK || len(hs.SessionKeys) == 0 || hs.ClientPub == nil {
		return nil, nil, errE2EAuthentication
	}
	clientPubX, err := decodeRawURLField(hs.ClientHello.X25519Client, 32)
	if err != nil {
		return nil, nil, errE2EAuthentication
	}
	shared, err := curve25519.X25519(serverPriv, clientPubX)
	if err != nil || len(shared) != 32 || bytes.Equal(shared, make([]byte, 32)) {
		return nil, nil, errE2EAuthentication
	}
	for _, sessionKey := range hs.SessionKeys {
		keys, err := deriveE2EKeys(hs.Transcript, shared, sessionKey)
		if err != nil {
			continue
		}
		kind, payload, err := e2eOpen(keys.controlC2A, e2eLaneControl, 0, envelope)
		if err != nil || kind != e2eKindControl {
			continue
		}
		var auth e2eAuthMessage
		if err := json.Unmarshal(payload, &auth); err != nil || auth.Type != "client-auth" {
			continue
		}
		if auth.TranscriptHash != hex.EncodeToString(hs.Transcript[:]) {
			return nil, nil, errE2EAuthentication
		}
		sig, err := decodeRawURLField(auth.Sig, ed25519.SignatureSize)
		if err != nil {
			return nil, nil, errE2EAuthentication
		}
		input := append([]byte("distance-e2e-client-auth-v1"), hs.Transcript[:]...)
		if !ed25519.Verify(hs.ClientPub, input, sig) {
			return nil, nil, errE2EAuthentication
		}
		serverSig := ed25519.Sign(e2eAgentPrivateKey, append([]byte("distance-e2e-server-auth-v1"), hs.Transcript[:]...))
		serverAuth, err := json.Marshal(e2eAuthMessage{
			Type:           "server-auth",
			TranscriptHash: hex.EncodeToString(hs.Transcript[:]),
			Sig:            e2eB64.EncodeToString(serverSig),
		})
		if err != nil {
			return nil, nil, err
		}
		out, err := e2eSeal(keys.controlA2C, e2eLaneControl, 0, e2eKindControl, serverAuth)
		if err != nil {
			return nil, nil, err
		}
		return keys, out, nil
	}
	return nil, nil, errE2EAuthentication
}

// e2eAgentPrivateKey is installed at startup from the pairing identity store.
// Tests may replace it when constructing an isolated store.
var e2eAgentPrivateKey ed25519.PrivateKey

// e2eCrypto tracks per-lane counters for one authenticated agent-side session.
type e2eCrypto struct {
	keys *e2eKeys

	controlSendMu     sync.Mutex
	controlSend       uint64
	controlSendBlocks uint64
	videoSendMu       sync.Mutex
	videoSend         uint64
	videoSendBlocks   uint64
	controlRecv       uint64
	videoRecv         uint64
	unreliableMu      sync.Mutex
	videoReplay       *replayWindow
}

func newE2ECrypto(keys *e2eKeys) *e2eCrypto {
	return &e2eCrypto{keys: keys, videoReplay: newReplayWindow()}
}

func e2eAESBlocks(payloadLen int) uint64 {
	// Count the kind byte and ciphertext padding conservatively, plus one GCM
	// authentication block. The record counter limit is normally reached first
	// for control traffic; video can reach the block limit sooner.
	return uint64((payloadLen+1+15)/16 + 1)
}

func e2eSealWithLimit(aead cipher.AEAD, lane uint32, counter uint64, usedBlocks *uint64, kind byte, payload []byte) ([]byte, error) {
	blocks := e2eAESBlocks(len(payload))
	if *usedBlocks+blocks >= e2eAESBlockLimit {
		return nil, errors.New("e2e lane AES block limit reached")
	}
	out, err := e2eSeal(aead, lane, counter, kind, payload)
	if err == nil {
		*usedBlocks += blocks
	}
	return out, err
}

func (c *e2eCrypto) sealControl(payload []byte) ([]byte, error) {
	c.controlSendMu.Lock()
	defer c.controlSendMu.Unlock()
	out, err := e2eSealWithLimit(c.keys.controlA2C, e2eLaneControl, c.controlSend, &c.controlSendBlocks, e2eKindControl, payload)
	if err == nil {
		c.controlSend++
	}
	return out, err
}

func (c *e2eCrypto) sealVideo(payload []byte) ([]byte, error) {
	c.videoSendMu.Lock()
	defer c.videoSendMu.Unlock()
	out, err := e2eSealWithLimit(c.keys.videoA2C, e2eLaneVideo, c.videoSend, &c.videoSendBlocks, e2eKindVideo, payload)
	if err == nil {
		c.videoSend++
	}
	return out, err
}

func (c *e2eCrypto) sealVideoFragment(payload []byte) ([]byte, error) {
	c.videoSendMu.Lock()
	defer c.videoSendMu.Unlock()
	out, err := e2eSealWithLimit(c.keys.videoA2C, e2eLaneVideo, c.videoSend, &c.videoSendBlocks, e2eKindVideoFragment, payload)
	if err == nil {
		c.videoSend++
	}
	return out, err
}

func (c *e2eCrypto) sealEndOfLane(lane uint32) ([]byte, error) {
	if lane == e2eLaneControl {
		c.controlSendMu.Lock()
		defer c.controlSendMu.Unlock()
		out, err := e2eSealWithLimit(c.keys.controlA2C, lane, c.controlSend, &c.controlSendBlocks, e2eKindEndOfLane, nil)
		if err == nil {
			c.controlSend++
		}
		return out, err
	}
	c.videoSendMu.Lock()
	defer c.videoSendMu.Unlock()
	out, err := e2eSealWithLimit(c.keys.videoA2C, lane, c.videoSend, &c.videoSendBlocks, e2eKindEndOfLane, nil)
	if err == nil {
		c.videoSend++
	}
	return out, err
}

func (c *e2eCrypto) openControl(envelope []byte) ([]byte, error) {
	kind, payload, err := e2eOpen(c.keys.controlC2A, e2eLaneControl, c.controlRecv, envelope)
	if err != nil {
		return nil, err
	}
	c.controlRecv++
	if kind == e2eKindEndOfLane {
		return nil, io.EOF
	}
	if kind != e2eKindControl {
		return nil, errors.New("unexpected e2e control record kind")
	}
	return payload, nil
}

// e2e fragmentation helpers. A fragment plaintext is the section 12.2 header
// followed by at most 1024 bytes of access-unit payload.
const e2eVideoFragmentPayloadMax = 1024

func fragmentVideoRecord(frameID uint32, record []byte, maxPayload int) ([][]byte, error) {
	if len(record) < 13 {
		return nil, errors.New("video record too short")
	}
	if maxPayload <= 0 || maxPayload > e2eVideoFragmentPayloadMax {
		maxPayload = e2eVideoFragmentPayloadMax
	}
	flags := record[0]
	ts := record[1:9]
	total := binary.BigEndian.Uint32(record[9:13])
	if int(total) != len(record)-13 || total > e2eMaxPlaintext {
		return nil, errors.New("invalid video record length")
	}
	au := record[13:]
	count := (len(au) + maxPayload - 1) / maxPayload
	if count == 0 {
		count = 1
	}
	if count > 0xffff {
		return nil, errors.New("video record requires too many fragments")
	}
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		start := i * maxPayload
		end := start + maxPayload
		if end > len(au) {
			end = len(au)
		}
		frag := make([]byte, 21, 21+end-start)
		binary.BigEndian.PutUint32(frag[0:4], frameID)
		binary.BigEndian.PutUint16(frag[4:6], uint16(i))
		binary.BigEndian.PutUint16(frag[6:8], uint16(count))
		frag[8] = flags
		copy(frag[9:17], ts)
		binary.BigEndian.PutUint32(frag[17:21], total)
		frag = append(frag, au[start:end]...)
		out = append(out, frag)
	}
	return out, nil
}
