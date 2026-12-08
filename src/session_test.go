package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"distancedesktop/agent/src/backend"
	"distancedesktop/agent/src/input"
)

type stopBackend struct {
	mu      sync.Mutex
	streams []*stopStream
}

func (b *stopBackend) Name() string { return "fake" }

func (b *stopBackend) ListDisplays(context.Context) ([]backend.Display, error) {
	return []backend.Display{{ID: 0, Width: 64, Height: 64, RefreshRate: 60}}, nil
}

func (b *stopBackend) StartStream(context.Context, backend.StartRequest) (backend.Stream, error) {
	s := &stopStream{chunks: make(chan backend.H264Chunk), done: make(chan struct{}), keyframes: make(chan struct{}, 1)}
	go s.run()
	b.mu.Lock()
	b.streams = append(b.streams, s)
	b.mu.Unlock()
	return s, nil
}

func (b *stopBackend) started() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.streams)
}

type stopStream struct {
	chunks    chan backend.H264Chunk
	done      chan struct{}
	closeOnce sync.Once
	keyframes chan struct{}
}

func (s *stopStream) run() {
	defer close(s.chunks)
	key := []byte{0, 0, 0, 1, 0x67, 0x42, 0x00, 0, 0, 1, 0x68, 0xce, 0x06, 0, 0, 0, 1, 0x65, 0x88, 0x11}
	slice := []byte{0, 0, 1, 0x41, 0x9a, 0x22}
	next := key
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case s.chunks <- backend.H264Chunk{Data: next}:
			next = slice
		case <-s.keyframes:
			next = key
		case <-s.done:
			return
		}
		select {
		case <-t.C:
		case <-s.done:
			return
		}
	}
}

func (s *stopStream) Chunks() <-chan backend.H264Chunk { return s.chunks }
func (s *stopStream) RequestKeyframe() {
	select {
	case s.keyframes <- struct{}{}:
	default:
	}
}
func (s *stopStream) Width() int    { return 64 }
func (s *stopStream) Height() int   { return 64 }
func (s *stopStream) FPS() int      { return 60 }
func (s *stopStream) Codec() string { return "h264" }
func (s *stopStream) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	return nil
}

func (s *stopStream) closed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// startStopTestAgent serves handleSession on a loopback WebTransport server backed
// by a fake backend and returns the /wt URL.
func startStopTestAgent(t *testing.T) (string, *stopBackend, func(string, string) *e2eTestClient) {
	t.Helper()
	fb := &stopBackend{}
	prev := activeBackend
	activeBackend = fb
	store, agentPub := makeE2ETestStore(t)
	// Use a deterministic non-zero test seed.
	var clientPriv ed25519.PrivateKey
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	clientPriv = ed25519.NewKeyFromSeed(seed)
	clientPub := clientPriv.Public().(ed25519.PublicKey)
	pairingKey := make([]byte, 32)
	for i := range pairingKey {
		pairingKey[i] = byte(0x70 + i)
	}
	if _, err := store.addDeviceWithSessionKey(clientPub, "session test viewer", pairingKey); err != nil {
		t.Fatal(err)
	}
	factory := func(clientSessionID, attemptID string) *e2eTestClient {
		client := newE2ETestClient(t, agentPub, pairingKey, clientSessionID, attemptID)
		client.setLongTermIdentity(clientPriv)
		return client
	}
	cm, err := newCertManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	up := &webtransport.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/wt", func(w http.ResponseWriter, r *http.Request) {
		s, err := up.Upgrade(w, r)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		go handleSession(s)
	})
	srv := &webtransport.Server{H3: &http3.Server{
		TLSConfig:  cm.TLSConfig(),
		QUICConfig: &quic.Config{EnableDatagrams: true},
		Handler:    mux,
	}}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(conn)
	t.Cleanup(func() {
		// Viewers have disconnected by now; the owner's exit tears the stream down.
		deadline := time.Now().Add(5 * time.Second)
		for streamActive() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if streamActive() {
			t.Error("stream still active after all viewers disconnected")
			stateMu.Lock()
			teardown()
			stateMu.Unlock()
		}
		srv.Close()
		conn.Close()
		activeBackend = prev
	})
	return "https://" + conn.LocalAddr().String() + "/wt", fb, factory
}

type testViewer struct {
	t      *testing.T
	sess   *webtransport.Session
	ctrl   *webtransport.Stream
	client *e2eTestClient
	msgs   chan map[string]any
	video  *webtransport.ReceiveStream
}

var testViewerAttemptCounter atomic.Uint64

func dialViewer(t *testing.T, url string, factory func(string, string) *e2eTestClient) *testViewer {
	t.Helper()
	n := testViewerAttemptCounter.Add(1)
	clientSessionID := fmt.Sprintf("cs_session_test_%d", n)
	attemptID := fmt.Sprintf("attempt_session_test_%d", n)
	client := factory(clientSessionID, attemptID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &webtransport.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}}
	t.Cleanup(func() { d.Close() })
	_, sess, err := d.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	ctrl, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open control: %v", err)
	}
	if err := writeU32Frame(ctrl, client.clientHelloRaw); err != nil {
		t.Fatalf("write client hello: %v", err)
	}
	serverHello, err := readU32Frame(ctrl, e2eMaxHandshake)
	if err != nil {
		t.Fatalf("read server hello: %v", err)
	}
	clientAuth := client.finishHandshake(serverHello)
	if err := writeU32Frame(ctrl, clientAuth); err != nil {
		t.Fatalf("write client auth: %v", err)
	}
	serverAuth, err := readU32Frame(ctrl, e2eMaxHandshake+32)
	if err != nil {
		t.Fatalf("read server auth: %v", err)
	}
	client.verifyServerAuth(serverAuth)
	v := &testViewer{t: t, sess: sess, ctrl: ctrl, client: client, msgs: make(chan map[string]any, 64)}
	t.Cleanup(func() { sess.CloseWithError(0, "") })
	go func() {
		defer close(v.msgs)
		for {
			envelope, err := readU32Frame(ctrl, e2eMaxPlaintext+32)
			if err != nil {
				return
			}
			payload := client.openControl(envelope)
			var m map[string]any
			if err := json.Unmarshal(payload, &m); err != nil {
				return
			}
			v.msgs <- m
		}
	}()
	v.send("select-attempt")
	v.expect("selected")
	v.send("list-displays")
	v.expect("displays")
	return v
}

func (v *testViewer) send(typ string) {
	v.t.Helper()
	payload := []byte(`{"type":"` + typ + `"}`)
	if typ == "select-attempt" {
		payload = v.client.selectionPayload()
	}
	v.sendPayload(payload)
}

func (v *testViewer) sendPayload(payload []byte) {
	v.t.Helper()
	if err := writeU32Frame(v.ctrl, v.client.sealControl(payload)); err != nil {
		v.t.Fatalf("send %s: %v", payload, err)
	}
}

// expect waits for a control message of type typ, failing on stream-ended
// unless that is what is expected.
func (v *testViewer) expect(typ string) {
	v.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m, ok := <-v.msgs:
			if !ok {
				v.t.Fatalf("control stream closed waiting for %q", typ)
			}
			got, _ := m["type"].(string)
			if got == typ {
				return
			}
			if got == "stream-ended" || got == "error" {
				v.t.Fatalf("got %v waiting for %q", m, typ)
			}
		case <-timeout:
			v.t.Fatalf("timed out waiting for %q", typ)
		}
	}
}

// expectNo fails if a control message of type typ arrives within d.
func (v *testViewer) expectNo(typ string, d time.Duration) {
	v.t.Helper()
	timeout := time.After(d)
	for {
		select {
		case m, ok := <-v.msgs:
			if !ok {
				v.t.Fatalf("control stream closed")
			}
			if m["type"] == typ {
				v.t.Fatalf("unexpected %q", typ)
			}
		case <-timeout:
			return
		}
	}
}

func (v *testViewer) start() {
	v.t.Helper()
	v.send("start")
	v.expect("started")
	if v.video != nil {
		// Relay v1 uses one WT video stream per end-to-end session. Rejoining a
		// capture reuses that lane instead of accepting a second stream.
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	vs, err := v.sess.AcceptUniStream(ctx)
	if err != nil {
		v.t.Fatalf("accept video: %v", err)
	}
	v.video = vs
}

// readVideo reads at least n bytes of video, failing on EOF or timeout.
func (v *testViewer) readVideo(n int) {
	v.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	read := 0
	for read < n {
		v.video.SetReadDeadline(deadline)
		envelope, err := readU32Frame(v.video, e2eMaxPlaintext+32)
		if err != nil {
			v.t.Fatalf("read video envelope: %v", err)
		}
		payload := v.client.openVideo(envelope)
		read += len(payload)
	}
}

// expectVideoIdle verifies that detaching from a capture does not close the
// session-long video lane and does not keep media flowing. Control and video
// are separate WT streams, so a frame already in flight may arrive after the
// stopped acknowledgement; drain those, then require one quiet interval.
func (v *testViewer) expectVideoIdle() {
	v.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		v.video.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		envelope, err := readU32Frame(v.video, e2eMaxPlaintext+32)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				v.video.SetReadDeadline(time.Time{})
				return
			}
			v.t.Fatalf("video lane closed or errored after stop: %v", err)
		}
		if time.Now().After(deadline) {
			v.t.Fatalf("video continued after stop: %d bytes", len(envelope))
		}
	}
}

func streamActive() bool {
	stateMu.Lock()
	defer stateMu.Unlock()
	return state != nil
}

func TestNonOwnerStopOnlyDetachesThatViewer(t *testing.T) {
	url, fb, factory := startStopTestAgent(t)
	owner := dialViewer(t, url, factory)
	owner.start()
	viewer := dialViewer(t, url, factory)
	viewer.start()
	viewer.readVideo(64)

	viewer.send("stop")
	viewer.expect("stopped")
	viewer.expectVideoIdle()

	owner.expectNo("stream-ended", 200*time.Millisecond)
	owner.readVideo(4096)
	if !streamActive() {
		t.Fatal("stream torn down by non-owner stop")
	}
	if fb.streams[0].closed() {
		t.Fatal("backend stream closed by non-owner stop")
	}

	// The viewer can rejoin the still-running stream.
	viewer.start()
	viewer.readVideo(64)
	if n := fb.started(); n != 1 {
		t.Fatalf("backend started %d streams, want 1", n)
	}
}

func TestOwnerStopEndsStreamForEveryone(t *testing.T) {
	url, fb, factory := startStopTestAgent(t)
	owner := dialViewer(t, url, factory)
	owner.start()
	viewer := dialViewer(t, url, factory)
	viewer.start()
	viewer.readVideo(64)

	owner.send("stop")
	owner.expect("stopped")
	viewer.expect("stream-ended")
	viewer.expectVideoIdle()
	if streamActive() {
		t.Fatal("stream still active after owner stop")
	}
	if !fb.streams[0].closed() {
		t.Fatal("backend stream not closed after owner stop")
	}
}

type heldInputRecorder struct {
	mu                        sync.Mutex
	presses, releases, closes int
}

func (*heldInputRecorder) Mouse(int, int) error         { return nil }
func (*heldInputRecorder) Move(int, int) error          { return nil }
func (*heldInputRecorder) Button(int, bool) error       { return nil }
func (*heldInputRecorder) Wheel(float64, float64) error { return nil }
func (i *heldInputRecorder) Key(_ string, down bool) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if down {
		i.presses++
	} else {
		i.releases++
	}
	return nil
}
func (i *heldInputRecorder) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.closes++
	return nil
}
func (i *heldInputRecorder) counts() (int, int, int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.presses, i.releases, i.closes
}

func TestNonOwnerStopPreservesOwnersHeldInput(t *testing.T) {
	recorder := &heldInputRecorder{}
	previous := newInjector
	newInjector = func() (input.Injector, error) { return recorder, nil }
	t.Cleanup(func() { newInjector = previous })
	url, _, factory := startStopTestAgent(t)
	owner := dialViewer(t, url, factory)
	owner.start()
	viewer := dialViewer(t, url, factory)
	viewer.start()
	inputPayload, err := json.Marshal(map[string]any{
		"type": "input", "kind": "key", "code": "KeyA", "down": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner.sendPayload(inputPayload)
	deadline := time.Now().Add(5 * time.Second)
	for {
		presses, _, _ := recorder.counts()
		if presses == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("owner key press not injected")
		}
		time.Sleep(time.Millisecond)
	}
	stateMu.Lock()
	controller := state.input
	stateMu.Unlock()
	viewer.send("stop")
	viewer.expect("stopped")
	viewer.expectVideoIdle()
	stateMu.Lock()
	preserved := state != nil && state.input == controller
	stateMu.Unlock()
	if !preserved {
		t.Fatal("non-owner stop replaced the owner's injector")
	}
	if _, releases, closes := recorder.counts(); releases != 0 || closes != 0 {
		t.Fatalf("non-owner stop released input: releases=%d closes=%d", releases, closes)
	}
	owner.send("stop")
	owner.expect("stopped")
	if _, releases, closes := recorder.counts(); releases != 1 || closes != 1 {
		t.Fatalf("owner stop did not release input: releases=%d closes=%d", releases, closes)
	}
}
