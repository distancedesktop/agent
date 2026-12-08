package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestRelayURLOwnedRestrictsDialbackOrigins(t *testing.T) {
	cfg := &relayEnrollmentConfig{
		BaseURL:      "https://relay.example",
		RelayOrigins: []string{"https://relay.example", "https://relay-backup.example:444"},
	}
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"https://relay.example/v1/data/wt", true},
		{"wss://relay.example/v1/data/ws", true},
		{"https://relay-backup.example:444/v1/data/wt", true},
		{"https://evil.example/v1/data/wt", false},
		{"https://relay.example.evil.example/v1/data/wt", false},
		{"http://relay.example/v1/data/wt", false},
		{"", false},
	} {
		if got := relayURLOwned(cfg, tc.url); got != tc.want {
			t.Errorf("relayURLOwned(%q)=%v want %v", tc.url, got, tc.want)
		}
	}
}

func TestRelayWSSControlTunnelRegisterAndHeartbeat(t *testing.T) {
	registered := make(chan map[string]any, 1)
	heartbeat := make(chan map[string]any, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agent-tunnel" {
			http.NotFound(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "test done")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		typ, raw, err := conn.Read(ctx)
		if err != nil || typ != websocket.MessageText {
			return
		}
		var registerMsg map[string]any
		if json.Unmarshal(raw, &registerMsg) != nil {
			return
		}
		registered <- registerMsg
		ack, _ := json.Marshal(map[string]any{"type": "register-ack", "host_id": registerMsg["host_id"], "tunnel_id": "tun_test", "heartbeat_interval_ms": 25})
		if err := conn.Write(ctx, websocket.MessageText, ack); err != nil {
			return
		}
		typ, raw, err = conn.Read(ctx)
		if err != nil || typ != websocket.MessageText {
			return
		}
		var heartbeatMsg map[string]any
		if json.Unmarshal(raw, &heartbeatMsg) != nil {
			return
		}
		heartbeat <- heartbeatMsg
		if heartbeatMsg["type"] == "heartbeat" {
			reply, _ := json.Marshal(map[string]any{"type": "heartbeat-ack", "sent_at_ms": heartbeatMsg["sent_at_ms"]})
			_ = conn.Write(ctx, websocket.MessageText, reply)
		}
	}))
	defer server.Close()

	cfg := &relayEnrollmentConfig{BaseURL: server.URL, EnrollmentToken: "ent_tunnel", HostID: "host_tunnel", RelayOrigins: []string{server.URL}}
	client := newRelayClient(cfg, nil, nil)
	client.httpClient = server.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := client.connectWSS(ctx)
	if err != nil {
		t.Fatalf("connectWSS: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- client.runTunnel(ctx, conn) }()
	select {
	case msg := <-registered:
		if msg["type"] != "agent-register" || msg["protocol"] != relayAgentProtocol || msg["enrollment_token"] != "ent_tunnel" || msg["host_id"] != "host_tunnel" {
			t.Fatalf("bad first tunnel message: %v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("no agent-register")
	}
	select {
	case msg := <-heartbeat:
		if msg["type"] != "heartbeat" || msg["tunnel_id"] != "tun_test" {
			t.Fatalf("bad heartbeat: %v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("no heartbeat")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runTunnel did not stop")
	}
}

func TestPrepareAttemptRequiresKnownRelaySession(t *testing.T) {
	cfg := &relayEnrollmentConfig{BaseURL: "https://relay.example", RelayOrigins: []string{"https://relay.example"}}
	client := newRelayClient(cfg, nil, nil)
	conn := &fakeRelayControlConn{writes: make(chan map[string]any, 1)}
	err := client.prepareAttempt(&relayTunnel{conn: conn}, map[string]any{
		"type":              "prepare-attempt",
		"relay_session_id":  "rs_unknown",
		"client_session_id": "cs_unknown",
		"attempt_id":        "attempt_unknown",
		"data_transport":    "wt",
		"agent_data_url":    "https://relay.example/v1/data/wt",
		"agent_data_token":  "adt_test",
	})
	if err == nil || !strings.Contains(err.Error(), "active relay session") {
		t.Fatalf("prepareAttempt unknown session err=%v", err)
	}
}

func TestRelayedPairingRequestPassesThroughPairingStart(t *testing.T) {
	svc, dir := newTestPairingService(t)
	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, msgA, err := newSPAKE2(code, spakeSideClient, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(pairStartRequest{PakeMsgA: b64.EncodeToString(msgA), ClientName: "relayed client"})
	if err != nil {
		t.Fatal(err)
	}
	conn := &fakeRelayControlConn{writes: make(chan map[string]any, 1)}
	tunnel := &relayTunnel{conn: conn}
	client := newRelayClient(&relayEnrollmentConfig{}, svc, nil)
	client.handleRelayedPairing(tunnel, map[string]any{
		"type":       "pairing-request",
		"request_id": "preq_test",
		"method":     http.MethodPost,
		"path":       "/pair/v1/start",
		"body_b64":   base64.StdEncoding.EncodeToString(body),
	})
	var response map[string]any
	select {
	case response = <-conn.writes:
	default:
		t.Fatal("no pairing-response written")
	}
	if response["type"] != "pairing-response" || response["request_id"] != "preq_test" {
		t.Fatalf("bad response envelope: %v", response)
	}
	if response["status"] != float64(http.StatusOK) {
		t.Fatalf("status=%v want 200", response["status"])
	}
	decoded, err := base64.StdEncoding.DecodeString(jsonString(response["body_b64"]))
	if err != nil {
		t.Fatalf("body_b64 is not standard padded base64: %v", err)
	}
	var start pairStartResponse
	if err := json.Unmarshal(decoded, &start); err != nil || start.SessionID == "" || start.PakeMsgB == "" {
		t.Fatalf("bad pairing start body %q: %v", decoded, err)
	}
}

func TestRelayedPairingRejectsUnknownPath(t *testing.T) {
	svc, _ := newTestPairingService(t)
	conn := &fakeRelayControlConn{writes: make(chan map[string]any, 1)}
	tunnel := &relayTunnel{conn: conn}
	client := newRelayClient(&relayEnrollmentConfig{}, svc, nil)
	client.handleRelayedPairing(tunnel, map[string]any{
		"request_id": "preq_bad",
		"method":     http.MethodPost,
		"path":       "/auth/v1/challenge",
		"body_b64":   base64.StdEncoding.EncodeToString([]byte(`{}`)),
	})
	response := <-conn.writes
	if response["status"] != float64(http.StatusNotFound) {
		t.Fatalf("status=%v want 404", response["status"])
	}
	decoded, _ := base64.StdEncoding.DecodeString(jsonString(response["body_b64"]))
	if bytes.Contains(decoded, []byte("ticket")) {
		t.Fatalf("legacy ticket endpoint exposed through relay pairing path: %s", decoded)
	}
}

func TestRelayRegisterMessageExactBaseline(t *testing.T) {
	cfg := &relayEnrollmentConfig{BaseURL: "https://relay.example", EnrollmentToken: "ent_test", HostID: "host_test", Name: "workstation"}
	client := newRelayClient(cfg, nil, func() []map[string]any {
		return []map[string]any{{"transport": "wt", "url": "https://host.example:52020/wt", "scope": "public", "cert_sha256": "abc"}}
	})
	msg := client.registerMessage()
	for key, want := range map[string]string{
		"type":          "agent-register",
		"protocol":      relayAgentProtocol,
		"host_id":       "host_test",
		"name":          "workstation",
		"agent_version": "0.1.0",
	} {
		if msg[key] != want {
			t.Errorf("%s=%v want %q", key, msg[key], want)
		}
	}
	if msg["enrollment_token"] != "ent_test" {
		t.Error("register message missing bearer enrollment_token")
	}
	endpoints, ok := msg["direct_endpoints"].([]map[string]any)
	if !ok || len(endpoints) != 1 || endpoints[0]["cert_sha256"] != "abc" {
		t.Fatalf("bad direct endpoints: %#v", msg["direct_endpoints"])
	}
}

func TestRelayEnrollmentFileRequiresPrivateMode(t *testing.T) {
	dir := t.TempDir()
	path := relayEnrollmentPath(dir)
	body := []byte(`{"base_url":"https://relay.example","enrollment_token":"ent","host_id":"host"}`)
	if err := writePrivateFile(path, body); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadRelayEnrollment(dir); err != nil || cfg == nil || cfg.HostID != "host" {
		t.Fatalf("load private enrollment: cfg=%v err=%v", cfg, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayEnrollment(dir); err == nil {
		t.Fatal("world-readable relay enrollment accepted")
	}
}

func TestValidateRelayEnrollmentKeepsEnrolledOriginWithExtras(t *testing.T) {
	cfg := &relayEnrollmentConfig{
		BaseURL:         "https://relay.example/",
		EnrollmentToken: "token",
		HostID:          "host",
		RelayOrigins:    []string{"https://relay-backup.example"},
	}
	if err := validateRelayEnrollment(cfg); err != nil {
		t.Fatal(err)
	}
	if !relayURLOwned(cfg, "https://relay.example/v1/data/wt") {
		t.Fatalf("enrolled relay missing from dial-back allowlist: %#v", cfg.RelayOrigins)
	}
	if !relayURLOwned(cfg, "https://relay-backup.example/v1/data/wt") {
		t.Fatalf("additional relay missing from dial-back allowlist: %#v", cfg.RelayOrigins)
	}
}

type blockingRelayControlConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *blockingRelayControlConn) WriteJSON(any) error { return nil }
func (c *blockingRelayControlConn) ReadJSON() ([]byte, error) {
	<-c.closed
	return nil, errors.New("closed")
}
func (c *blockingRelayControlConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestRelayRegisterAckWaitTimesOut(t *testing.T) {
	oldTimeout := relayRegisterAckTimeout
	relayRegisterAckTimeout = 50 * time.Millisecond
	t.Cleanup(func() { relayRegisterAckTimeout = oldTimeout })
	cfg := &relayEnrollmentConfig{BaseURL: "https://relay.example", EnrollmentToken: "ent", HostID: "host"}
	client := newRelayClient(cfg, nil, nil)
	conn := &blockingRelayControlConn{closed: make(chan struct{})}
	started := time.Now()
	err := client.runTunnel(context.Background(), conn)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("runTunnel err=%v", err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("register-ack timeout took %s", elapsed)
	}
}

type scriptedRelayControlConn struct {
	reads chan error
	ack   []byte
}

func (c *scriptedRelayControlConn) WriteJSON(any) error { return nil }
func (c *scriptedRelayControlConn) ReadJSON() ([]byte, error) {
	if c.ack != nil {
		ack := c.ack
		c.ack = nil
		return ack, nil
	}
	if err, ok := <-c.reads; ok {
		return nil, err
	}
	return nil, errors.New("closed")
}
func (c *scriptedRelayControlConn) Close() error {
	select {
	case c.reads <- errors.New("closed"):
	default:
	}
	return nil
}

func TestEstablishedWTTunnelDropRetriesWTImmediately(t *testing.T) {
	cfg := &relayEnrollmentConfig{BaseURL: "https://relay.example", EnrollmentToken: "ent", HostID: "host"}
	client := newRelayClient(cfg, nil, nil)
	ack := []byte(`{"type":"register-ack","host_id":"host","tunnel_id":"tun","heartbeat_interval_ms":15000}`)
	var wtMu sync.Mutex
	wtDials := 0
	client.dialWT = func(context.Context) (relayControlConn, error) {
		// Simulate the stale probe timestamp a successful reconnect would otherwise
		// carry from the failed probe that preceded it. A successful WT dial must
		// clear it before the tunnel is considered established.
		client.lastWTProbe = time.Now()
		wtMu.Lock()
		wtDials++
		wtMu.Unlock()
		reads := make(chan error, 2)
		reads <- errors.New("network reset")
		return &scriptedRelayControlConn{reads: reads, ack: append([]byte(nil), ack...)}, nil
	}
	client.dialWSS = func(context.Context) (relayControlConn, error) {
		return nil, errors.New("wss unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go client.run(ctx)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		wtMu.Lock()
		n := wtDials
		wtMu.Unlock()
		if n >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("WT was not retried after established tunnel dropped; dials=%d", wtDials)
}

func TestSessionCloseCancelsPendingWSSDataDial(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	wssURL := "wss://" + strings.TrimPrefix(server.URL, "https://")
	cfg := &relayEnrollmentConfig{BaseURL: server.URL, EnrollmentToken: "ent", HostID: "host", RelayOrigins: []string{server.URL}}
	client := newRelayClient(cfg, nil, nil)
	client.httpClient = server.Client()
	client.sessionsMu.Lock()
	client.sessions["rs_close"] = relaySessionMeta{relaySessionID: "rs_close", clientSessionID: "cs_close", started: time.Now()}
	client.sessionsMu.Unlock()
	done := make(chan error, 1)
	go func() {
		done <- client.prepareAttempt(nil, map[string]any{
			"type":              "prepare-attempt",
			"relay_session_id":  "rs_close",
			"client_session_id": "cs_close",
			"attempt_id":        "attempt_close",
			"data_transport":    "wss",
			"agent_data_url":    wssURL,
			"agent_data_token":  "adt_test",
		})
	}()
	deadline := time.Now().Add(time.Second)
	for {
		client.sessionsMu.Lock()
		_, pending := client.attempts["attempt_close"]
		client.sessionsMu.Unlock()
		if pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("attempt was not registered")
		}
		time.Sleep(time.Millisecond)
	}
	client.handleSessionClose(map[string]any{"type": "session-close", "relay_session_id": "rs_close", "attempt_id": "attempt_close"})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pending dial unexpectedly succeeded after session-close")
		}
	case <-time.After(time.Second):
		t.Fatal("session-close did not cancel pending WSS data dial")
	}
}

func TestRelaySessionMetadataSurvivesExpiryWhileRTCActive(t *testing.T) {
	client := newRelayClient(&relayEnrollmentConfig{}, nil, nil)
	client.sessionsMu.Lock()
	client.sessions["rs_rtc"] = relaySessionMeta{relaySessionID: "rs_rtc", clientSessionID: "cs", started: time.Now().Add(-3 * time.Minute)}
	client.sessionsMu.Unlock()
	client.rtcMu.Lock()
	client.rtcs["attempt_rtc"] = newRTCAnswerer(client, "rs_rtc", "attempt_rtc")
	client.rtcMu.Unlock()
	client.handleTunnelMessage(nil, []byte(`{"type":"heartbeat-ack","sent_at_ms":1}`))
	client.sessionsMu.Lock()
	_, kept := client.sessions["rs_rtc"]
	client.sessionsMu.Unlock()
	if !kept {
		t.Fatal("active RTC relay session metadata expired")
	}
	client.rtcMu.Lock()
	delete(client.rtcs, "attempt_rtc")
	client.rtcMu.Unlock()
	client.handleTunnelMessage(nil, []byte(`{"type":"heartbeat-ack","sent_at_ms":2}`))
	client.sessionsMu.Lock()
	_, kept = client.sessions["rs_rtc"]
	client.sessionsMu.Unlock()
	if kept {
		t.Fatal("abandoned relay session metadata was not expired")
	}
}

func TestAbandonedPreOfferRTCAnswererExpires(t *testing.T) {
	client := newRelayClient(&relayEnrollmentConfig{}, nil, nil)
	client.sessionsMu.Lock()
	client.sessions["rs_abandoned_rtc"] = relaySessionMeta{relaySessionID: "rs_abandoned_rtc", clientSessionID: "cs", started: time.Now().Add(-3 * time.Minute)}
	client.sessionsMu.Unlock()
	rtc := newRTCAnswerer(client, "rs_abandoned_rtc", "attempt_abandoned_rtc")
	rtc.createdAt = time.Now().Add(-3 * time.Minute)
	client.rtcMu.Lock()
	client.rtcs["attempt_abandoned_rtc"] = rtc
	client.rtcMu.Unlock()
	client.handleTunnelMessage(nil, []byte(`{"type":"heartbeat-ack","sent_at_ms":1}`))
	client.rtcMu.Lock()
	_, rtcKept := client.rtcs["attempt_abandoned_rtc"]
	client.rtcMu.Unlock()
	client.sessionsMu.Lock()
	_, sessionKept := client.sessions["rs_abandoned_rtc"]
	client.sessionsMu.Unlock()
	if rtcKept || sessionKept {
		t.Fatalf("abandoned pre-offer RTC state kept: rtc=%v session=%v", rtcKept, sessionKept)
	}
}

func TestCanceledRTCTransportDoesNotPinSessionMetadata(t *testing.T) {
	client := newRelayClient(&relayEnrollmentConfig{}, nil, nil)
	client.sessionsMu.Lock()
	client.sessions["rs_closed_rtc"] = relaySessionMeta{relaySessionID: "rs_closed_rtc", clientSessionID: "cs", started: time.Now().Add(-3 * time.Minute)}
	client.sessionsMu.Unlock()
	rtc := newRTCAnswerer(client, "rs_closed_rtc", "attempt_closed_rtc")
	ctx, cancel := context.WithCancel(context.Background())
	rtc.transport = &rtcSessionTransport{ctx: ctx, cancel: cancel}
	cancel()
	client.rtcMu.Lock()
	client.rtcs["attempt_closed_rtc"] = rtc
	client.rtcMu.Unlock()
	client.handleTunnelMessage(nil, []byte(`{"type":"heartbeat-ack","sent_at_ms":1}`))
	client.rtcMu.Lock()
	_, rtcKept := client.rtcs["attempt_closed_rtc"]
	client.rtcMu.Unlock()
	client.sessionsMu.Lock()
	_, sessionKept := client.sessions["rs_closed_rtc"]
	client.sessionsMu.Unlock()
	if rtcKept || sessionKept {
		t.Fatalf("closed RTC state kept: rtc=%v session=%v", rtcKept, sessionKept)
	}
}

func TestRelayBackoffOnlyResetsAfterStableTunnel(t *testing.T) {
	backoff := 500 * time.Millisecond
	backoff = nextRelayBackoff(backoff, false)
	if backoff != time.Second {
		t.Fatalf("unstable tunnel backoff=%s want 1s", backoff)
	}
	backoff = nextRelayBackoff(backoff, false)
	if backoff != 2*time.Second {
		t.Fatalf("repeated unstable tunnel backoff=%s want 2s", backoff)
	}
	backoff = nextRelayBackoff(backoff, true)
	if backoff != 500*time.Millisecond {
		t.Fatalf("stable tunnel backoff=%s want reset", backoff)
	}
	for i := 0; i < 12; i++ {
		backoff = nextRelayBackoff(backoff, false)
	}
	if backoff != 30*time.Second {
		t.Fatalf("backoff cap=%s want 30s", backoff)
	}
}
