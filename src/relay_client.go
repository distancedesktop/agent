package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
)

const relayAgentProtocol = "distance-relay-agent-v1"

// relayRegisterAckTimeout bounds registration before heartbeat machinery can
// start. It is a variable so tests can use a short timeout.
var relayRegisterAckTimeout = 10 * time.Second

// A tunnel must stay up this long before its disconnect proves the control
// path healthy enough to restart the backoff schedule.
var relayTunnelStableAfter = 30 * time.Second

func nextRelayBackoff(backoff time.Duration, stable bool) time.Duration {
	if stable {
		return 500 * time.Millisecond
	}
	backoff *= 2
	if backoff > 30*time.Second {
		return 30 * time.Second
	}
	return backoff
}

type relayControlConn interface {
	WriteJSON(any) error
	ReadJSON() ([]byte, error)
	Close() error
}

type wtRelayControlConn struct {
	sess   *webtransport.Session
	stream *webtransport.Stream
	reader *bufio.Reader
	dialer *webtransport.Dialer
}

func (c *wtRelayControlConn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > 64<<10 {
		return errors.New("relay control message too large")
	}
	_ = c.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	defer c.stream.SetWriteDeadline(time.Time{})
	return writeFrame(c.stream, append(data, '\n'))
}

func (c *wtRelayControlConn) ReadJSON() ([]byte, error) {
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, errors.New("empty relay control message")
	}
	if len(line) > 64<<10 {
		return nil, errors.New("relay control message too large")
	}
	return line, nil
}

func (c *wtRelayControlConn) Close() error {
	_ = c.sess.CloseWithError(0, "agent tunnel closing")
	return c.dialer.Close()
}

type wssRelayControlConn struct {
	conn *websocket.Conn
	ctx  context.Context
}

func (c *wssRelayControlConn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > 64<<10 {
		return errors.New("relay control message too large")
	}
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	return c.conn.Write(ctx, websocket.MessageText, data)
}

func (c *wssRelayControlConn) ReadJSON() ([]byte, error) {
	typ, data, err := c.conn.Read(c.ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, errors.New("relay control tunnel expected text websocket message")
	}
	if len(data) > 64<<10 {
		return nil, errors.New("relay control message too large")
	}
	return data, nil
}

func (c *wssRelayControlConn) Close() error {
	return c.conn.Close(websocket.StatusNormalClosure, "agent tunnel closing")
}

type relayedAttempt struct {
	relaySessionID  string
	clientSessionID string
	attemptID       string

	mu     sync.Mutex
	closer func()
	closed bool
}

func (a *relayedAttempt) setCloser(closer func()) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		if closer != nil {
			closer()
		}
		return
	}
	a.closer = closer
	a.mu.Unlock()
}

func (a *relayedAttempt) close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	closer := a.closer
	a.mu.Unlock()
	if closer != nil {
		closer()
	}
}

func (a *relayedAttempt) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

type relaySessionMeta struct {
	relaySessionID  string
	clientSessionID string
	clientSubject   string
	started         time.Time
}

type relayClient struct {
	cfg        *relayEnrollmentConfig
	pairing    *pairingService
	endpoints  func() []map[string]any
	transports []string
	version    string
	httpClient *http.Client // nil means http.DefaultClient; tests may install a CA-aware client

	sessionsMu sync.Mutex
	sessions   map[string]relaySessionMeta
	attempts   map[string]*relayedAttempt

	rtcMu sync.Mutex
	rtcs  map[string]*rtcAnswerer

	currentMu   sync.Mutex
	currentConn relayControlConn
	lastWTProbe time.Time

	dialWT  func(context.Context) (relayControlConn, error)
	dialWSS func(context.Context) (relayControlConn, error)
}

func newRelayClient(cfg *relayEnrollmentConfig, pairing *pairingService, endpoints func() []map[string]any) *relayClient {
	client := &relayClient{
		cfg:        cfg,
		pairing:    pairing,
		endpoints:  endpoints,
		transports: []string{"wt", "wrtc", "ws", "wss"},
		version:    "0.1.0",
		sessions:   map[string]relaySessionMeta{},
		attempts:   map[string]*relayedAttempt{},
		rtcs:       map[string]*rtcAnswerer{},
	}
	client.dialWT = client.connectWT
	client.dialWSS = client.connectWSS
	return client
}

func relayEndpointURL(base, path string, websocketScheme bool) string {
	u, err := relayURLFor(base, path, websocketScheme)
	if err != nil {
		return ""
	}
	return u
}

func (r *relayClient) connectWT(ctx context.Context) (relayControlConn, error) {
	tunnelURL := relayEndpointURL(r.cfg.BaseURL, "/v1/agent-tunnel", false)
	if tunnelURL == "" {
		return nil, errors.New("invalid relay base URL")
	}
	dialer := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
			MaxIdleTimeout:                   60 * time.Second,
			KeepAlivePeriod:                  10 * time.Second,
		},
	}
	rsp, sess, err := dialer.Dial(ctx, tunnelURL, http.Header{})
	if err != nil {
		status := 0
		if rsp != nil {
			status = rsp.StatusCode
		}
		_ = dialer.Close()
		return nil, fmt.Errorf("relay WT tunnel dial status=%d: %w", status, err)
	}
	stream, err := sess.OpenStreamSync(ctx)
	if err != nil {
		_ = sess.CloseWithError(0, "control stream failed")
		_ = dialer.Close()
		return nil, err
	}
	return &wtRelayControlConn{sess: sess, stream: stream, reader: bufio.NewReader(stream), dialer: dialer}, nil
}

func (r *relayClient) httpClientOrDefault() *http.Client {
	if r.httpClient != nil {
		return r.httpClient
	}
	return http.DefaultClient
}

func (r *relayClient) connectWSS(ctx context.Context) (relayControlConn, error) {
	tunnelURL := relayEndpointURL(r.cfg.BaseURL, "/v1/agent-tunnel", true)
	if tunnelURL == "" {
		return nil, errors.New("invalid relay base URL")
	}
	// http.DefaultTransport honors HTTPS_PROXY. The websocket client uses this
	// transport for the upgrade, including its proxy configuration.
	conn, rsp, err := websocket.Dial(ctx, tunnelURL, &websocket.DialOptions{HTTPClient: r.httpClientOrDefault()})
	if err != nil {
		status := 0
		if rsp != nil {
			status = rsp.StatusCode
		}
		return nil, fmt.Errorf("relay WSS tunnel dial status=%d: %w", status, err)
	}
	conn.SetReadLimit(64 << 10)
	return &wssRelayControlConn{conn: conn, ctx: context.Background()}, nil
}

type relayTunnel struct {
	conn     relayControlConn
	client   *relayClient
	tunnelID string
	sendMu   sync.Mutex
}

func (t *relayTunnel) send(v any) error {
	t.sendMu.Lock()
	defer t.sendMu.Unlock()
	return t.conn.WriteJSON(v)
}

func (r *relayClient) registerMessage() map[string]any {
	endpoints := []map[string]any{}
	if r.endpoints != nil {
		endpoints = r.endpoints()
	}
	return map[string]any{
		"type":             "agent-register",
		"protocol":         relayAgentProtocol,
		"host_id":          r.cfg.HostID,
		"enrollment_token": r.cfg.EnrollmentToken,
		"name":             r.cfg.Name,
		"agent_version":    r.version,
		"transports":       append([]string(nil), r.transports...),
		"direct_endpoints": endpoints,
	}
}

func (r *relayClient) runTunnel(ctx context.Context, conn relayControlConn) error {
	t := &relayTunnel{conn: conn, client: r}
	r.currentMu.Lock()
	r.currentConn = conn
	r.currentMu.Unlock()
	defer func() {
		r.currentMu.Lock()
		if r.currentConn == conn {
			r.currentConn = nil
		}
		r.currentMu.Unlock()
		conn.Close()
	}()
	if err := t.send(r.registerMessage()); err != nil {
		return fmt.Errorf("agent-register: %w", err)
	}
	type ackReadResult struct {
		raw []byte
		err error
	}
	ackRead := make(chan ackReadResult, 1)
	go func() {
		raw, err := conn.ReadJSON()
		ackRead <- ackReadResult{raw: raw, err: err}
	}()
	var raw []byte
	var err error
	select {
	case result := <-ackRead:
		raw = result.raw
		err = result.err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(relayRegisterAckTimeout):
		return errors.New("register-ack read timed out")
	}
	if err != nil {
		return fmt.Errorf("register-ack read: %w", err)
	}
	var ack struct {
		Type                string `json:"type"`
		HostID              string `json:"host_id"`
		TunnelID            string `json:"tunnel_id"`
		HeartbeatIntervalMS int    `json:"heartbeat_interval_ms"`
	}
	if err := json.Unmarshal(raw, &ack); err != nil || ack.Type != "register-ack" {
		return fmt.Errorf("invalid register-ack: %s", raw)
	}
	if ack.HostID != "" && ack.HostID != r.cfg.HostID {
		return errors.New("register-ack host_id mismatch")
	}
	interval := time.Duration(ack.HeartbeatIntervalMS) * time.Millisecond
	if interval <= 0 || interval > 15*time.Second {
		interval = 15 * time.Second
	}
	t.tunnelID = ack.TunnelID
	log.Printf("relay tunnel registered host=%s tunnel=%s heartbeat=%s", r.cfg.HostID, ack.TunnelID, interval)

	readErr := make(chan error, 1)
	var lastActivityMu sync.Mutex
	lastActivity := time.Now()
	markActivity := func() {
		lastActivityMu.Lock()
		lastActivity = time.Now()
		lastActivityMu.Unlock()
	}
	activity := func() time.Time {
		lastActivityMu.Lock()
		defer lastActivityMu.Unlock()
		return lastActivity
	}
	go func() {
		for {
			msg, err := conn.ReadJSON()
			if err != nil {
				readErr <- err
				return
			}
			markActivity()
			r.handleTunnelMessage(t, msg)
		}
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	deadCheck := time.NewTicker(interval / 2)
	defer deadCheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			return fmt.Errorf("relay tunnel read: %w", err)
		case <-ticker.C:
			if err := t.send(map[string]any{
				"type":       "heartbeat",
				"tunnel_id":  ack.TunnelID,
				"sent_at_ms": time.Now().UnixMilli(),
			}); err != nil {
				return fmt.Errorf("relay heartbeat: %w", err)
			}
		case <-deadCheck.C:
			if time.Since(activity()) > 3*interval {
				return errors.New("relay tunnel dead timeout")
			}
		}
	}
}

// CloseTunnelForReregister drops the current control tunnel so the normal
// reconnect path immediately re-registers endpoint metadata. Certificate
// rotation uses this when practical; the replacement tunnel carries the new hash.
func (r *relayClient) CloseTunnelForReregister() {
	r.currentMu.Lock()
	conn := r.currentConn
	r.currentMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (r *relayClient) run(ctx context.Context) {
	backoff := 500 * time.Millisecond
	for ctx.Err() == nil {
		var conn relayControlConn
		var err error
		transport := "wt"
		if r.lastWTProbe.IsZero() || time.Since(r.lastWTProbe) >= 5*time.Minute {
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			conn, err = r.dialWT(dialCtx)
			cancel()
			if err != nil {
				// The cooldown applies to fallback operation after a WT dial failure.
				// A previously established WT tunnel does not prove WT is broken, so
				// its disconnect does not start this cooldown.
				r.lastWTProbe = time.Now()
				log.Printf("relay WT tunnel: %v", err)
			}
		} else {
			err = errors.New("WT re-probe interval has not elapsed")
		}
		if err == nil && transport == "wt" {
			// A successful WT attempt is not a failed probe. Clearing the failure
			// timestamp lets the next reconnect retry WT immediately even when the
			// established tunnel drops soon after it was dialed.
			r.lastWTProbe = time.Time{}
		}
		if err != nil {
			transport = "wss"
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			conn, err = r.dialWSS(dialCtx)
			cancel()
			if err != nil {
				log.Printf("relay WSS tunnel: %v", err)
			}
		}
		stableTunnel := false
		if err == nil {
			log.Printf("relay control tunnel connected using %s", transport)
			runCtx := ctx
			cancelRun := context.CancelFunc(nil)
			if transport == "wss" {
				// While on the fallback, force a reconnect often enough to re-probe
				// the preferred QUIC/WebTransport tunnel at most once every 5 minutes.
				runCtx, cancelRun = context.WithTimeout(ctx, 5*time.Minute)
			}
			started := time.Now()
			err = r.runTunnel(runCtx, conn)
			stableTunnel = time.Since(started) >= relayTunnelStableAfter
			if cancelRun != nil {
				cancelRun()
			}
			if ctx.Err() == nil {
				log.Printf("relay control tunnel disconnected: %v", err)
			}
		}
		backoff = nextRelayBackoff(backoff, stableTunnel)
		if ctx.Err() != nil {
			return
		}
		// Exponential backoff with jitter: half the current backoff plus up to
		// another half, so reconnects never synchronize across agents.
		delay := backoff/2 + time.Duration(rand.Float64()*float64(backoff/2))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func jsonString(v any) string {
	s, _ := v.(string)
	return s
}

func (r *relayClient) handleTunnelMessage(t *relayTunnel, raw []byte) {
	// Relay sessions are short-lived connect intents. Bound metadata even if the
	// relay never sends an explicit close for an abandoned intent, but keep it
	// only while a live or recently created RTC answerer can still receive
	// trickle ICE. Expired answerers are removed here rather than pinning the
	// metadata forever when no offer or terminal peer state ever arrives.
	activeRTCSessions := r.pruneRTCAnswerers(time.Now())
	r.sessionsMu.Lock()
	for id, session := range r.sessions {
		if time.Since(session.started) > 2*time.Minute {
			if _, active := activeRTCSessions[id]; active {
				continue
			}
			delete(r.sessions, id)
		}
	}
	r.sessionsMu.Unlock()
	var msg map[string]any
	if err := json.Unmarshal(raw, &msg); err != nil {
		log.Printf("relay control: bad JSON: %v", err)
		return
	}
	typ := jsonString(msg["type"])
	switch typ {
	case "heartbeat-ack":
		// Any tunnel traffic updates liveness; no additional action is needed.
	case "pairing-request":
		go r.handleRelayedPairing(t, msg)
	case "session-start":
		hostID := jsonString(msg["host_id"])
		tunnelID := jsonString(msg["tunnel_id"])
		if hostID != "" && hostID != r.cfg.HostID {
			log.Printf("relay session-start ignored for wrong host_id %q", hostID)
			return
		}
		if tunnelID != "" && t.tunnelID != "" && tunnelID != t.tunnelID {
			log.Printf("relay session-start ignored for stale tunnel_id %q", tunnelID)
			return
		}
		r.sessionsMu.Lock()
		r.sessions[jsonString(msg["relay_session_id"])] = relaySessionMeta{
			relaySessionID:  jsonString(msg["relay_session_id"]),
			clientSessionID: jsonString(msg["client_session_id"]),
			clientSubject:   jsonString(msg["client_subject"]),
			started:         time.Now(),
		}
		r.sessionsMu.Unlock()
		log.Printf("relay session-start rs=%s cs=%s subject=%q (untrusted)", jsonString(msg["relay_session_id"]), jsonString(msg["client_session_id"]), jsonString(msg["client_subject"]))
	case "prepare-attempt":
		go r.handlePrepareAttempt(t, msg)
	case "rtc-transports":
		r.handleRTCTransports(msg)
	case "rtc-offer":
		r.handleRTCOffer(t, msg)
	case "rtc-ice":
		r.handleRTCICE(msg)
	case "session-close":
		r.handleSessionClose(msg)
	case "error":
		log.Printf("relay control error code=%s message=%q", jsonString(msg["code"]), jsonString(msg["message"]))
	default:
		log.Printf("relay control: ignoring unknown type %q", typ)
	}
}

func (r *relayClient) handleRelayedPairing(t *relayTunnel, msg map[string]any) {
	requestID := jsonString(msg["request_id"])
	status := http.StatusBadRequest
	body := []byte(`{"error":"pairing failed"}`)
	if r.pairing != nil && jsonString(msg["method"]) == http.MethodPost {
		encoded := jsonString(msg["body_b64"])
		reqBody, err := base64.StdEncoding.DecodeString(encoded)
		if err == nil && len(reqBody) <= 16<<10 {
			path := jsonString(msg["path"])
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(reqBody))
			req.Header.Set("Content-Type", "application/json")
			switch path {
			case "/pair/v1/start":
				r.pairing.handlePairStart(recorder, req)
			case "/pair/v1/finish":
				r.pairing.handlePairFinish(recorder, req)
			default:
				recorder.WriteHeader(http.StatusNotFound)
			}
			status = recorder.Code
			body = recorder.Body.Bytes()
		}
	}
	if len(body) > 16<<10 {
		status = http.StatusBadGateway
		body = []byte(`{"error":"pairing response too large"}`)
	}
	_ = t.send(map[string]any{
		"type":       "pairing-response",
		"request_id": requestID,
		"status":     status,
		"body_b64":   base64.StdEncoding.EncodeToString(body),
	})
}

func (r *relayClient) rememberAttempt(attempt *relayedAttempt) {
	r.sessionsMu.Lock()
	r.attempts[attempt.attemptID] = attempt
	r.sessionsMu.Unlock()
}

func (r *relayClient) forgetAttempt(attemptID string) {
	r.sessionsMu.Lock()
	delete(r.attempts, attemptID)
	r.sessionsMu.Unlock()
}

func (r *relayClient) handlePrepareAttempt(t *relayTunnel, msg map[string]any) {
	attemptID := jsonString(msg["attempt_id"])
	log.Printf("relay prepare-attempt %s transport=%s", attemptID, jsonString(msg["data_transport"]))
	if err := r.prepareAttempt(t, msg); err != nil {
		log.Printf("relay prepare-attempt %s failed: %v", attemptID, err)
	}
}

func (r *relayClient) prepareAttempt(t *relayTunnel, msg map[string]any) error {
	dataTransport := jsonString(msg["data_transport"])
	dataURL := jsonString(msg["agent_data_url"])
	token := jsonString(msg["agent_data_token"])
	attemptID := jsonString(msg["attempt_id"])
	if dataURL == "" || token == "" || attemptID == "" {
		return errors.New("prepare-attempt missing URL, token, or attempt ID")
	}
	if !relayURLOwned(r.cfg, dataURL) {
		return errors.New("prepare-attempt agent_data_url is outside enrolled relay origins")
	}
	relaySessionID := jsonString(msg["relay_session_id"])
	clientSessionID := jsonString(msg["client_session_id"])
	r.sessionsMu.Lock()
	session, sessionKnown := r.sessions[relaySessionID]
	r.sessionsMu.Unlock()
	if !sessionKnown || session.clientSessionID != clientSessionID {
		return errors.New("prepare-attempt does not match an active relay session")
	}
	if expires := jsonString(msg["expires_at"]); expires != "" {
		if at, err := time.Parse(time.RFC3339, expires); err == nil && time.Now().After(at) {
			return errors.New("prepare-attempt expired")
		}
	}
	attempt := &relayedAttempt{
		relaySessionID:  relaySessionID,
		clientSessionID: clientSessionID,
		attemptID:       attemptID,
	}
	r.rememberAttempt(attempt)
	defer r.forgetAttempt(attemptID)
	r.sessionsMu.Lock()
	_, sessionStillKnown := r.sessions[relaySessionID]
	r.sessionsMu.Unlock()
	if !sessionStillKnown {
		attempt.close()
		return errors.New("relay session closed before attempt registration")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	attempt.setCloser(cancel)
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+token)
	switch dataTransport {
	case "wt":
		dialer := &webtransport.Dialer{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			QUICConfig: &quic.Config{
				EnableDatagrams:                  true,
				EnableStreamResetPartialDelivery: true,
				MaxIdleTimeout:                   60 * time.Second,
				KeepAlivePeriod:                  10 * time.Second,
			},
		}
		defer dialer.Close()
		rsp, sess, err := dialer.Dial(ctx, dataURL, hdr)
		if err != nil {
			status := 0
			if rsp != nil {
				status = rsp.StatusCode
			}
			return fmt.Errorf("WT data dial status=%d: %w", status, err)
		}
		attempt.setCloser(func() { _ = sess.CloseWithError(0, "relay session closed") })
		if attempt.isClosed() {
			return errors.New("relay session closed before WT data dial completed")
		}
		handleSessionForDevice(wrapRelayedWTSession(sess), "")
	case "wss":
		conn, rsp, err := websocket.Dial(ctx, dataURL, &websocket.DialOptions{HTTPClient: r.httpClientOrDefault(), HTTPHeader: hdr})
		if err != nil {
			status := 0
			if rsp != nil {
				status = rsp.StatusCode
			}
			return fmt.Errorf("WSS data dial status=%d: %w", status, err)
		}
		attempt.setCloser(func() { _ = conn.Close(websocket.StatusNormalClosure, "relay session closed") })
		if attempt.isClosed() {
			return errors.New("relay session closed before WSS data dial completed")
		}
		conn.SetReadLimit(e2eMaxPlaintext + 64)
		store, hostID := currentE2EIdentity()
		handshakeCtx, handshakeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		crypto, meta, err := performE2EWebsocketServerHandshake(handshakeCtx, conn, store, hostID, false)
		handshakeCancel()
		if err != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, "e2e authentication failed")
			return err
		}
		handleSessionForDevice(newRelayedWSSessionTransport(conn, dataURL, meta, crypto), meta.DeviceID)
	default:
		return fmt.Errorf("unsupported data_transport %q", dataTransport)
	}
	return nil
}

func (r *relayClient) handleSessionClose(msg map[string]any) {
	attemptID := jsonString(msg["attempt_id"])
	relaySessionID := jsonString(msg["relay_session_id"])
	r.sessionsMu.Lock()
	attempts := make([]*relayedAttempt, 0, 1)
	for id, attempt := range r.attempts {
		if (attemptID != "" && id == attemptID) || (relaySessionID != "" && attempt.relaySessionID == relaySessionID) {
			attempts = append(attempts, attempt)
		}
	}
	r.sessionsMu.Unlock()
	for _, attempt := range attempts {
		attempt.close()
	}
	r.closeRTC(attemptID, relaySessionID)
	if relaySessionID != "" {
		r.sessionsMu.Lock()
		delete(r.sessions, relaySessionID)
		r.sessionsMu.Unlock()
	}
	log.Printf("relay session-close rs=%s attempt=%s reason=%s", relaySessionID, attemptID, jsonString(msg["reason"]))
}

func (r *relayClient) pruneRTCAnswerers(now time.Time) map[string]struct{} {
	active := map[string]struct{}{}
	closers := []*rtcAnswerer{}
	r.rtcMu.Lock()
	for id, rtc := range r.rtcs {
		if rtc.retainRelaySession(now) {
			active[rtc.relaySessionID] = struct{}{}
			continue
		}
		closers = append(closers, rtc)
		delete(r.rtcs, id)
	}
	r.rtcMu.Unlock()
	for _, rtc := range closers {
		rtc.Close()
	}
	return active
}

func (r *relayClient) closeRTC(attemptID, relaySessionID string) {
	r.rtcMu.Lock()
	var closers []*rtcAnswerer
	for id, rtc := range r.rtcs {
		if (attemptID != "" && id == attemptID) || (relaySessionID != "" && rtc.relaySessionID == relaySessionID) {
			closers = append(closers, rtc)
			delete(r.rtcs, id)
		}
	}
	r.rtcMu.Unlock()
	for _, rtc := range closers {
		rtc.Close()
	}
}

func (r *relayClient) handleRTCTransports(msg map[string]any) {
	// The answerer is created when the SDP offer arrives. rtc-transports supplies
	// the authoritative ICE server list, so cache it by attempt for that offer.
	relaySessionID := jsonString(msg["relay_session_id"])
	r.sessionsMu.Lock()
	_, sessionKnown := r.sessions[relaySessionID]
	r.sessionsMu.Unlock()
	if !sessionKnown {
		log.Printf("rtc-transports ignored for unknown relay_session_id %q", relaySessionID)
		return
	}
	r.rtcMu.Lock()
	rtc := r.rtcs[jsonString(msg["attempt_id"])]
	if rtc == nil {
		rtc = newRTCAnswerer(r, jsonString(msg["relay_session_id"]), jsonString(msg["attempt_id"]))
		r.rtcs[jsonString(msg["attempt_id"])] = rtc
	}
	rtc.setICEServers(msg["ice_servers"])
	r.rtcMu.Unlock()
}

func (r *relayClient) handleRTCOffer(t *relayTunnel, msg map[string]any) {
	if err := r.answerRTCOffer(t, msg); err != nil {
		log.Printf("rtc-offer attempt=%s failed: %v", jsonString(msg["attempt_id"]), err)
	}
}

func (r *relayClient) handleRTCICE(msg map[string]any) {
	relaySessionID := jsonString(msg["relay_session_id"])
	r.sessionsMu.Lock()
	_, sessionKnown := r.sessions[relaySessionID]
	r.sessionsMu.Unlock()
	if !sessionKnown {
		return
	}
	r.rtcMu.Lock()
	rtc := r.rtcs[jsonString(msg["attempt_id"])]
	r.rtcMu.Unlock()
	if rtc != nil {
		rtc.AddRemoteCandidate(msg)
	}
}

var _ io.Reader = (*bufio.Reader)(nil)
var _ = strings.TrimSpace
