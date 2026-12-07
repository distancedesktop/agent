package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	pairingSessionLifetime = 5 * time.Minute
	maxPairingSessions     = 32
	authChallengeLifetime  = 60 * time.Second
	authTicketLifetime     = 60 * time.Second
	authDomain             = "distance-auth-v1"
)

type pairingSession struct {
	id         string
	windowID   string
	clientName string
	pakeA      []byte
	pakeB      []byte
	agent      *spake2
	expires    time.Time
}

type authChallenge struct {
	deviceID string
	nonce    []byte
	expires  time.Time
}

type authTicket struct {
	deviceID string
	expires  time.Time
}

type pairingService struct {
	dir      string
	store    *deviceStore
	spkiHash func() []byte
	certHash func() []byte

	mu         sync.Mutex
	sessions   map[string]*pairingSession
	challenges map[string]authChallenge
	tickets    map[string]authTicket
}

func newPairingService(dir string, store *deviceStore, spkiHash, certHash func() []byte) *pairingService {
	return &pairingService{
		dir:        dir,
		store:      store,
		spkiHash:   spkiHash,
		certHash:   certHash,
		sessions:   map[string]*pairingSession{},
		challenges: map[string]authChallenge{},
		tickets:    map[string]authTicket{},
	}
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func randomB64(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

func decodeB64Field(s string, maxLen int) ([]byte, error) {
	if s == "" || len(s) > base64.RawURLEncoding.EncodedLen(maxLen) {
		return nil, errors.New("invalid field")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > maxLen {
		return nil, errors.New("invalid field")
	}
	return b, nil
}

func hkdfKey(secret []byte, info string) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, []byte("distance-pair-v1"), []byte(info))
	out := make([]byte, 32)
	_, err := io.ReadFull(r, out)
	return out, err
}

func confirmationMAC(key []byte, side string, transcript [32]byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(side))
	h.Write(transcript[:])
	return h.Sum(nil)
}

// sealBox encodes nonce||ciphertext in the single protocol `sealed` string.
// The spec does not state how nonce and ciphertext are encoded together.
func sealBoxWithNonce(key, nonce, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce size")
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	return append(append([]byte(nil), nonce...), sealed...), nil
}

func sealBox(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	return sealBoxWithNonce(key, nonce, plaintext)
}

func openBox(key, box []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(box) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("sealed box too short")
	}
	return gcm.Open(nil, box[:gcm.NonceSize()], box[gcm.NonceSize():], nil)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return false
	}
	return true
}

func (s *pairingService) pairError(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "pairing failed"})
}

type pairStartRequest struct {
	PakeMsgA   string `json:"pake_msg_A"`
	ClientName string `json:"client_name"`
}

type pairStartResponse struct {
	PakeMsgB  string `json:"pake_msg_B"`
	SessionID string `json:"session_id"`
}

type pairFinishRequest struct {
	SessionID string `json:"session_id"`
	ConfirmA  string `json:"confirm_A"`
	Sealed    string `json:"sealed"`
}

type pairFinishResponse struct {
	ConfirmB string `json:"confirm_B"`
	Sealed   string `json:"sealed"`
}

func (s *pairingService) cleanupLocked(now time.Time) {
	for id, sess := range s.sessions {
		if now.After(sess.expires) {
			delete(s.sessions, id)
		}
	}
	for nonce, ch := range s.challenges {
		if now.After(ch.expires) {
			delete(s.challenges, nonce)
		}
	}
	for ticket, t := range s.tickets {
		if now.After(t.expires) {
			delete(s.tickets, ticket)
		}
	}
}

func (s *pairingService) handlePairStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req pairStartRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	window, windowErr := loadPairingWindow(s.dir)
	pakeA, err := decodeB64Field(req.PakeMsgA, 32)
	if err != nil || len(pakeA) != 32 || strings.TrimSpace(req.ClientName) == "" || len(req.ClientName) > 128 {
		s.pairError(w)
		return
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	if windowErr != nil {
		// Sessions cannot finish without an active pairing window. Do not let
		// abandoned pre-authentication state keep the bound full after it closes.
		clear(s.sessions)
		s.mu.Unlock()
		s.pairError(w)
		return
	}
	for id, sess := range s.sessions {
		if sess.windowID != window.ID {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) >= maxPairingSessions {
		s.mu.Unlock()
		s.pairError(w)
		return
	}
	s.mu.Unlock()
	agent, pakeB, err := newSPAKE2(window.Code, spakeSideAgent, rand.Reader)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	sessionID, err := randomB64(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	sess := &pairingSession{
		id:         sessionID,
		windowID:   window.ID,
		clientName: req.ClientName,
		pakeA:      pakeA,
		pakeB:      pakeB,
		agent:      agent,
		expires:    time.Now().Add(pairingSessionLifetime),
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	if len(s.sessions) >= maxPairingSessions {
		s.mu.Unlock()
		s.pairError(w)
		return
	}
	s.sessions[sessionID] = sess
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, pairStartResponse{PakeMsgB: b64.EncodeToString(pakeB), SessionID: sessionID})
}

func (s *pairingService) handlePairFinish(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req pairFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// Serialize confirmation against the shared window file. Without this,
	// parallel wrong-code guesses could all pass the open-window check before
	// any failure was recorded, defeating the five-attempt limit.
	pairingWindowMu.Lock()
	defer pairingWindowMu.Unlock()
	window, err := loadPairingWindow(s.dir)
	if err != nil {
		s.pairError(w)
		return
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	sess, ok := s.sessions[req.SessionID]
	if ok {
		delete(s.sessions, req.SessionID)
	}
	s.mu.Unlock()
	if !ok || sess.windowID != window.ID {
		s.pairError(w)
		return
	}
	confirmA, err := decodeB64Field(req.ConfirmA, 32)
	if err != nil || len(confirmA) != 32 {
		s.pairError(w)
		return
	}
	sealed, err := decodeB64Field(req.Sealed, 512)
	if err != nil {
		s.pairError(w)
		return
	}
	sharedK, err := sess.agent.finish(sess.pakeA)
	if err != nil {
		s.pairError(w)
		return
	}
	kConfirm, err := hkdfKey(sharedK, "confirm")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	kSeal, err := hkdfKey(sharedK, "seal")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	transcript := pairingTranscript(sess.pakeA, sess.clientName, sess.id, sess.pakeB)
	wantConfirm := confirmationMAC(kConfirm, "A", transcript)
	if subtle.ConstantTimeCompare(confirmA, wantConfirm) != 1 {
		attempts := recordPairingAttempt(s.dir)
		auditLog("pairing_attempt_failed", "reason", "bad_confirmation", "attempt", attempts, "max_attempts", pairingMaxAttempts)
		s.pairError(w)
		return
	}
	plaintext, err := openBox(kSeal, sealed)
	if err != nil || len(plaintext) < ed25519.PublicKeySize {
		attempts := recordPairingAttempt(s.dir)
		auditLog("pairing_attempt_failed", "reason", "bad_sealed_box", "attempt", attempts, "max_attempts", pairingMaxAttempts)
		s.pairError(w)
		return
	}
	clientPub := ed25519.PublicKey(append([]byte(nil), plaintext[:ed25519.PublicKeySize]...))
	clientName := string(plaintext[ed25519.PublicKeySize:])
	if clientName == "" {
		clientName = sess.clientName
	}
	deviceID := deviceIDForPublicKey(clientPub)
	_, _, alreadyPaired, lookupErr := s.store.lookupDevice(deviceID)
	if lookupErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	wasRevoked := deviceWasRevoked(s.dir, deviceID)
	sessionKey, err := hkdfKey(sharedK, "session")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	if _, err := s.store.addDeviceWithSessionKey(clientPub, clientName, sessionKey); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	spki := s.spkiHash()
	certHash := s.certHash()
	if len(spki) != sha256.Size || len(certHash) != sha256.Size {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	responsePlaintext := append(append(append([]byte(nil), s.store.pub...), spki...), certHash...)
	responseSealed, err := sealBox(kSeal, responsePlaintext)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pairing failed"})
		return
	}
	confirmB := confirmationMAC(kConfirm, "B", transcript)
	auditLog("pairing_success", "device_id", deviceID)
	if alreadyPaired || wasRevoked {
		auditLog("device_repaired", "device_id", deviceID)
	}
	closePairingWindow(s.dir)
	writeJSON(w, http.StatusOK, pairFinishResponse{
		ConfirmB: b64.EncodeToString(confirmB),
		Sealed:   b64.EncodeToString(responseSealed),
	})
}

type authChallengeRequest struct {
	DeviceID string `json:"device_id"`
}

type authChallengeResponse struct {
	Nonce    string `json:"nonce"`
	AgentSig string `json:"agent_sig"`
}

type authResponseRequest struct {
	DeviceID string `json:"device_id"`
	Sig      string `json:"sig"`
}

type authResponse struct {
	Ticket   string `json:"ticket"`
	SPKIHash string `json:"spki_hash"`
	CertHash string `json:"cert_hash"`
}

func authSignMessage(nonce []byte) []byte {
	msg := make([]byte, 0, len(authDomain)+len(nonce))
	msg = append(msg, authDomain...)
	msg = append(msg, nonce...)
	return msg
}

func (s *pairingService) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req authChallengeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, _, ok, err := s.store.lookupDevice(req.DeviceID); err != nil {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "challenge", "reason", "store_unavailable")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device store unavailable"})
		return
	} else if !ok {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "challenge", "reason", "unknown_device")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown device"})
		return
	}
	nonce, err := randomBytes(32)
	if err != nil {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "challenge", "reason", "internal")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth failed"})
		return
	}
	sig := ed25519.Sign(s.store.priv, authSignMessage(nonce))
	key := b64.EncodeToString(nonce)
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	for key, old := range s.challenges {
		if old.deviceID == req.DeviceID {
			delete(s.challenges, key)
		}
	}
	s.challenges[key] = authChallenge{deviceID: req.DeviceID, nonce: nonce, expires: time.Now().Add(authChallengeLifetime)}
	s.mu.Unlock()
	auditLog("auth_challenge_issued", "device_id", req.DeviceID)
	writeJSON(w, http.StatusOK, authChallengeResponse{Nonce: key, AgentSig: b64.EncodeToString(sig)})
}

func (s *pairingService) handleAuthResponse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req authResponseRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	_, clientPub, ok, err := s.store.lookupDevice(req.DeviceID)
	if err != nil {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "store_unavailable")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device store unavailable"})
		return
	}
	if !ok {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "unknown_device")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown device"})
		return
	}
	sig, err := decodeB64Field(req.Sig, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "bad_signature")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "auth failed"})
		return
	}
	// The response only carries device_id and sig in the shared spec, so the
	// nonce is implicit: a device may have one outstanding challenge at a time.
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	var ch authChallenge
	var chKey string
	found := false
	for key, candidate := range s.challenges {
		if candidate.deviceID == req.DeviceID {
			ch = candidate
			chKey = key
			found = true
			break
		}
	}
	if found {
		delete(s.challenges, chKey)
	}
	s.mu.Unlock()
	if !found {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "no_challenge")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "auth failed"})
		return
	}
	if !ed25519.Verify(clientPub, authSignMessage(ch.nonce), sig) {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "bad_signature")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "auth failed"})
		return
	}
	spki := s.spkiHash()
	certHash := s.certHash()
	if len(spki) != sha256.Size || len(certHash) != sha256.Size {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "internal")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth failed"})
		return
	}
	ticket, err := randomB64(32)
	if err != nil {
		auditLog("auth_challenge_fail", "device_id", req.DeviceID, "stage", "response", "reason", "internal")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "auth failed"})
		return
	}
	s.mu.Lock()
	s.tickets[ticket] = authTicket{deviceID: req.DeviceID, expires: time.Now().Add(authTicketLifetime)}
	s.mu.Unlock()
	s.store.touchDevice(req.DeviceID)
	auditLog("auth_challenge_pass", "device_id", req.DeviceID)
	writeJSON(w, http.StatusOK, authResponse{
		Ticket:   ticket,
		SPKIHash: fmt.Sprintf("%x", spki),
		CertHash: fmt.Sprintf("%x", certHash),
	})
}

func (s *pairingService) sessionKeysForDevice(deviceID string) ([][]byte, bool) {
	d, _, ok, err := s.store.lookupDevice(deviceID)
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

// issueTicket mints a single-use ticket inside an already authenticated
// channel. It is the same ticket type returned by /auth/v1/response, but does
// not expose another unauthenticated HTTP round trip just for a transport upgrade.
func (s *pairingService) issueTicket(deviceID string) (string, error) {
	if _, _, ok, err := s.store.lookupDevice(deviceID); err != nil || !ok {
		return "", errors.New("unknown device")
	}
	ticket, err := randomB64(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.cleanupLocked(time.Now())
	s.tickets[ticket] = authTicket{deviceID: deviceID, expires: time.Now().Add(authTicketLifetime)}
	s.mu.Unlock()
	return ticket, nil
}

// consumeTicket atomically validates and consumes a single-use ticket.
// The device must still be paired when the ticket is presented; revocation
// invalidates even unexpired tickets that have not been used yet.
func (s *pairingService) consumeTicket(ticket string) (string, bool) {
	if ticket == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked(time.Now())
	t, ok := s.tickets[ticket]
	if !ok || time.Now().After(t.expires) {
		return "", false
	}
	if _, _, ok, err := s.store.lookupDevice(t.deviceID); err != nil {
		return "", false
	} else if !ok {
		delete(s.tickets, ticket)
		return "", false
	}
	delete(s.tickets, ticket)
	return t.deviceID, true
}

// registerPairingRoutes exposes only the PAKE pairing exchange. It is safe on
// the plaintext port because the pin-derived PAKE session encrypts the identity
// exchange and never issues a bearer ticket.
func (s *pairingService) registerPairingRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/pair/v1/start", s.handlePairStart)
	mux.HandleFunc("/pair/v1/finish", s.handlePairFinish)
}

// registerRoutes additionally exposes the legacy ticket-issuing device-auth
// flow. Those routes must stay on HTTPS: their ticket is a bearer credential.
func (s *pairingService) registerRoutes(mux *http.ServeMux) {
	s.registerPairingRoutes(mux)
	mux.HandleFunc("/auth/v1/challenge", s.handleAuthChallenge)
	mux.HandleFunc("/auth/v1/response", s.handleAuthResponse)
}

func spkiHashFromCertDER(der []byte) ([]byte, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return h[:], nil
}

func certManagerCertHash(cm *certManager) func() []byte {
	return func() []byte {
		fp := cm.ActiveFingerprint()
		return append([]byte(nil), fp...)
	}
}

func staticCertHash(der []byte) func() []byte {
	return func() []byte {
		h := sha256.Sum256(der)
		return h[:]
	}
}

func certManagerSPKIHash(cm *certManager) func() []byte {
	return func() []byte {
		cm.mu.RLock()
		defer cm.mu.RUnlock()
		if len(cm.entries) == 0 || len(cm.entries[0].Cert.Certificate) == 0 {
			return nil
		}
		h, err := spkiHashFromCertDER(cm.entries[0].Cert.Certificate[0])
		if err != nil {
			return nil
		}
		return h
	}
}

func staticCertSPKIHash(der []byte) func() []byte {
	return func() []byte {
		h, err := spkiHashFromCertDER(der)
		if err != nil {
			return nil
		}
		return h
	}
}
