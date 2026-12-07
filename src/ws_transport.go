package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/hkdf"
)

const (
	wsEncryptionVersion = "distance-ws-aes-gcm-v1"
	wsKindControl       = byte(1)
	wsKindVideo         = byte(2)
	wsNonceSize         = 12
)

type wsClientHello struct {
	Type       string `json:"type"`
	DeviceID   string `json:"device_id"`
	Nonce      string `json:"nonce"`
	Encryption string `json:"encryption"`
}

type wsServerHello struct {
	Type       string `json:"type"`
	Nonce      string `json:"nonce"`
	Encryption string `json:"encryption"`
}

type wsClientAuth struct {
	Type        string `json:"type"`
	ClientNonce string `json:"client_nonce"`
	ServerNonce string `json:"server_nonce"`
}

type wsServerAuth struct {
	Type         string         `json:"type"`
	ClientNonce  string         `json:"client_nonce"`
	ServerNonce  string         `json:"server_nonce"`
	WebTransport map[string]any `json:"webtransport,omitempty"`
}

type wsSecureChannel struct {
	conn *websocket.Conn

	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD

	writeMu     sync.Mutex
	sendCounter uint64
	recvCounter uint64
}

func wsTrafficKeys(sessionKey, clientNonce, serverNonce []byte) (clientToServer, serverToClient cipher.AEAD, err error) {
	salt := append(append([]byte(nil), clientNonce...), serverNonce...)
	derive := func(info string) (cipher.AEAD, error) {
		key := make([]byte, 32)
		if _, err := io.ReadFull(hkdf.New(sha256.New, sessionKey, salt, []byte(info)), key); err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
	clientToServer, err = derive("distance-ws-client-v1")
	if err != nil {
		return nil, nil, err
	}
	serverToClient, err = derive("distance-ws-server-v1")
	if err != nil {
		return nil, nil, err
	}
	return clientToServer, serverToClient, nil
}

func wsNonce(counter uint64) []byte {
	out := make([]byte, wsNonceSize)
	binary.BigEndian.PutUint64(out[4:], counter)
	return out
}

func (c *wsSecureChannel) writeEncrypted(ctx context.Context, kind byte, payload []byte) error {
	// The counter order must match the order of websocket messages on the wire.
	// Hold the mutex through Write: two goroutines can otherwise interleave a
	// slow video write with a fast control write and send the higher counter first.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	counter := c.sendCounter
	c.sendCounter++

	plaintext := make([]byte, 0, len(payload)+1)
	plaintext = append(plaintext, kind)
	plaintext = append(plaintext, payload...)
	nonce := wsNonce(counter)
	sealed := c.sendAEAD.Seal(nil, nonce, plaintext, nil)
	msg := append(nonce, sealed...)
	return c.conn.Write(ctx, websocket.MessageBinary, msg)
}

func (c *wsSecureChannel) decryptMessage(msg []byte) (byte, []byte, error) {
	if len(msg) < wsNonceSize+c.recvAEAD.Overhead()+1 {
		return 0, nil, errors.New("encrypted websocket message too short")
	}
	counter := binary.BigEndian.Uint64(msg[4:wsNonceSize])
	if counter != c.recvCounter {
		return 0, nil, fmt.Errorf("encrypted websocket message counter mismatch: got %d, want %d", counter, c.recvCounter)
	}
	plaintext, err := c.recvAEAD.Open(nil, msg[:wsNonceSize], msg[wsNonceSize:], nil)
	if err != nil {
		return 0, nil, err
	}
	c.recvCounter++
	if len(plaintext) == 0 {
		return 0, nil, errors.New("encrypted websocket message missing kind")
	}
	return plaintext[0], plaintext[1:], nil
}

func (c *wsSecureChannel) readEncrypted(ctx context.Context) (byte, []byte, error) {
	typ, msg, err := c.conn.Read(ctx)
	if err != nil {
		return 0, nil, err
	}
	if typ != websocket.MessageBinary {
		return 0, nil, errors.New("expected encrypted binary websocket message")
	}
	return c.decryptMessage(msg)
}

type wsSessionTransport struct {
	conn   *websocket.Conn
	secure *wsSecureChannel
	ctrl   *wsControlChannel
	ctx    context.Context
	cancel context.CancelFunc
	remote string
}

func (s *wsSessionTransport) Context() context.Context { return s.ctx }
func (s *wsSessionTransport) RemoteAddr() string       { return s.remote }

func (s *wsSessionTransport) AcceptControl() (controlChannel, error) {
	return s.ctrl, nil
}

func (s *wsSessionTransport) OpenVideoStream() (videoFrameWriter, error) {
	return &wsVideoWriter{sess: s}, nil
}

func (s *wsSessionTransport) CloseWithError(_ int, reason string) error {
	s.cancel()
	return s.conn.Close(websocket.StatusPolicyViolation, reason)
}

func (s *wsSessionTransport) close() {
	s.cancel()
	_ = s.conn.Close(websocket.StatusNormalClosure, "closing")
}

type wsControlChannel struct {
	sess *wsSessionTransport
}

func (c *wsControlChannel) ReadMessage() ([]byte, error) {
	for {
		kind, payload, err := c.sess.secure.readEncrypted(c.sess.ctx)
		if err != nil {
			return nil, err
		}
		if kind != wsKindControl {
			return nil, errors.New("unexpected video message from client")
		}
		return payload, nil
	}
}

func (c *wsControlChannel) WriteMessage(msg []byte) error {
	ctx, cancel := context.WithTimeout(c.sess.ctx, 250*time.Millisecond)
	defer cancel()
	return c.sess.secure.writeEncrypted(ctx, wsKindControl, msg)
}

func (c *wsControlChannel) Close() error {
	// The WebSocket carries both control and video. Closing the logical control
	// channel is a no-op; the session itself owns the underlying connection.
	return nil
}

type wsVideoWriter struct {
	sess *wsSessionTransport
}

func (w *wsVideoWriter) WriteFrame(frame []byte) error {
	ctx, cancel := context.WithTimeout(w.sess.ctx, 100*time.Millisecond)
	defer cancel()
	return w.sess.secure.writeEncrypted(ctx, wsKindVideo, frame)
}

func (w *wsVideoWriter) Close() error {
	// Video is a logical channel over the same encrypted WebSocket, not a
	// separate stream; detaching a subscriber must not close the control plane.
	return nil
}

func wsJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
}

func decodeWSNonce(value string) ([]byte, error) {
	nonce, err := b64.DecodeString(value)
	if err != nil || len(nonce) != 16 {
		return nil, errors.New("invalid websocket nonce")
	}
	return nonce, nil
}

func readWSJSONText(ctx context.Context, conn *websocket.Conn, out any) error {
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return err
	}
	if typ != websocket.MessageText {
		return errors.New("expected plaintext websocket handshake message")
	}
	return json.Unmarshal(data, out)
}

func writeWSJSONText(ctx context.Context, conn *websocket.Conn, v any) error {
	return conn.Write(ctx, websocket.MessageText, wsJSON(v))
}

func websocketHostForWT(host string, wtPort int) string {
	hostname, _, err := net.SplitHostPort(host)
	if err != nil {
		hostname = strings.Trim(host, "[]")
	}
	return net.JoinHostPort(hostname, strconv.Itoa(wtPort))
}

func webtransportUpgradeInfo(r *http.Request, pairing *pairingService, deviceID string, wtPort int, certHash func() []byte, includeCertPin bool) map[string]any {
	if wtPort <= 0 || pairing == nil {
		return nil
	}
	ticket, err := pairing.issueTicket(deviceID)
	if err != nil {
		return nil
	}
	info := map[string]any{
		"url": fmt.Sprintf("https://%s/wt?ticket=%s", websocketHostForWT(r.Host, wtPort), ticket),
	}
	if fp := certHash(); includeCertPin && len(fp) == sha256.Size {
		info["algorithm"] = "sha-256"
		info["fingerprint"] = fmt.Sprintf("%x", fp)
	}
	return info
}

func failWSHandshake(conn *websocket.Conn, message string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = writeWSJSONText(ctx, conn, map[string]string{"type": "error", "message": message})
	_ = conn.Close(websocket.StatusPolicyViolation, message)
}

// acceptEncryptedWebSocket upgrades /ws and runs the pairing-key handshake.
// The ticket-based HTTP auth flow is intentionally not used here: on plaintext
// ws:// URLs a query ticket would expose the bearer secret, while the pairing
// session key authenticates and encrypts the channel without any ambient credential.
func acceptEncryptedWebSocket(w http.ResponseWriter, r *http.Request, pairing *pairingService, wtPort int, certHash func() []byte, includeCertPin bool) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// There are no cookies or ambient credentials on this endpoint. The
		// encrypted pairing-key handshake below is the authentication, so browser
		// origin cannot be confused into using another origin's authority.
		InsecureSkipVerify: true,
	})
	if err != nil {
		log.Printf("WS upgrade rejected from %s: %v", r.RemoteAddr, err)
		return
	}
	conn.SetReadLimit(1024 * 1024)

	handshakeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var hello wsClientHello
	if err := readWSJSONText(handshakeCtx, conn, &hello); err != nil {
		failWSHandshake(conn, "invalid websocket handshake")
		return
	}
	if hello.Type != "client-hello" || hello.Encryption != wsEncryptionVersion {
		failWSHandshake(conn, "unsupported websocket encryption")
		return
	}
	clientNonce, err := decodeWSNonce(hello.Nonce)
	if err != nil || hello.DeviceID == "" {
		failWSHandshake(conn, "invalid websocket handshake")
		return
	}
	sessionKeys, ok := pairing.sessionKeysForDevice(hello.DeviceID)
	if !ok {
		failWSHandshake(conn, "pair again")
		return
	}
	serverNonce, err := randomBytes(16)
	if err != nil {
		failWSHandshake(conn, "internal error")
		return
	}
	if err := writeWSJSONText(handshakeCtx, conn, wsServerHello{
		Type:       "server-hello",
		Nonce:      b64.EncodeToString(serverNonce),
		Encryption: wsEncryptionVersion,
	}); err != nil {
		return
	}

	typ, encryptedAuth, err := conn.Read(handshakeCtx)
	if err != nil || typ != websocket.MessageBinary {
		failWSHandshake(conn, "websocket authentication failed")
		return
	}
	var secure *wsSecureChannel
	for _, sessionKey := range sessionKeys {
		clientToServer, serverToClient, err := wsTrafficKeys(sessionKey, clientNonce, serverNonce)
		if err != nil {
			failWSHandshake(conn, "internal error")
			return
		}
		candidate := &wsSecureChannel{conn: conn, sendAEAD: serverToClient, recvAEAD: clientToServer}
		kind, payload, err := candidate.decryptMessage(encryptedAuth)
		if err != nil || kind != wsKindControl {
			continue
		}
		var candidateAuth wsClientAuth
		if err := json.Unmarshal(payload, &candidateAuth); err != nil || candidateAuth.Type != "client-auth" || candidateAuth.ClientNonce != hello.Nonce || candidateAuth.ServerNonce != b64.EncodeToString(serverNonce) {
			continue
		}
		secure = candidate
		break
	}
	if secure == nil {
		failWSHandshake(conn, "websocket authentication failed")
		return
	}

	serverAuth := wsServerAuth{
		Type:         "server-auth",
		ClientNonce:  hello.Nonce,
		ServerNonce:  b64.EncodeToString(serverNonce),
		WebTransport: webtransportUpgradeInfo(r, pairing, hello.DeviceID, wtPort, certHash, includeCertPin),
	}
	if err := secure.writeEncrypted(handshakeCtx, wsKindControl, wsJSON(serverAuth)); err != nil {
		return
	}

	ctx, cancelSession := context.WithCancel(context.Background())
	sess := &wsSessionTransport{
		conn:   conn,
		secure: secure,
		ctx:    ctx,
		cancel: cancelSession,
		remote: r.RemoteAddr,
	}
	sess.ctrl = &wsControlChannel{sess: sess}
	log.Printf("WS encrypted session authenticated from %s", r.RemoteAddr)
	go handleSessionForDevice(sess, hello.DeviceID)
}

func wsHandler(pairing *pairingService, wtPort int, certHash func() []byte, includeCertPin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		acceptEncryptedWebSocket(w, r, pairing, wtPort, certHash, includeCertPin)
	}
}
