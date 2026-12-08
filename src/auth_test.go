package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"distancedesktop/agent/src/backend"
)

// fakeBackend streams a repeating SPS/PPS/IDR access unit until closed.
type fakeBackend struct{}

func (fakeBackend) Name() string { return "fake" }

func (fakeBackend) ListDisplays(context.Context) ([]backend.Display, error) {
	return []backend.Display{{ID: 0, Width: 64, Height: 32, RefreshRate: 60}}, nil
}

func (fakeBackend) StartStream(context.Context, backend.StartRequest) (backend.Stream, error) {
	s := &fakeStream{ch: make(chan backend.H264Chunk), done: make(chan struct{})}
	go func() {
		defer close(s.ch)
		au := []byte{0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 1, 0x65, 0x88, 0x84}
		t := time.NewTicker(10 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-t.C:
				select {
				case s.ch <- backend.H264Chunk{Data: au, Keyframe: true}:
				case <-s.done:
					return
				}
			}
		}
	}()
	return s, nil
}

type fakeStream struct {
	ch   chan backend.H264Chunk
	done chan struct{}
}

func (s *fakeStream) Chunks() <-chan backend.H264Chunk { return s.ch }
func (s *fakeStream) Width() int                       { return 64 }
func (s *fakeStream) Height() int                      { return 32 }
func (s *fakeStream) FPS() int                         { return 60 }
func (s *fakeStream) Codec() string                    { return "h264" }
func (s *fakeStream) Close() error {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	return nil
}

// startAuthTestAgent serves the real /wt handler on a random UDP port. The
// upgrade itself is unauthenticated; distance-e2e-v1 inside the first control
// stream is the authentication boundary.
func startAuthTestAgent(t *testing.T) (string, ed25519.PublicKey, *deviceStore) {
	t.Helper()
	prevBackend := activeBackend
	activeBackend = fakeBackend{}
	cm, err := newCertManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store, agentPub := makeE2ETestStore(t)
	up := &webtransport.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/wt", wtHandler(up, nil))
	srv := &webtransport.Server{H3: &http3.Server{
		TLSConfig:  cm.TLSConfig(),
		QUICConfig: &quic.Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true},
		Handler:    mux,
	}}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(conn)
	t.Cleanup(func() {
		stateMu.Lock()
		teardown()
		stateMu.Unlock()
		srv.Close()
		conn.Close()
		activeBackend = prevBackend
	})
	return "https://" + conn.LocalAddr().String() + "/wt", agentPub, store
}

func dial(t *testing.T, ctx context.Context, rawURL string, hdr http.Header) (*http.Response, *webtransport.Session, error) {
	t.Helper()
	d := &webtransport.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { d.Close() })
	return d.Dial(ctx, rawURL, hdr)
}

func dialWTE2E(t *testing.T, rawURL string, client *e2eTestClient) (*webtransport.Session, *webtransport.Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &webtransport.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}}
	t.Cleanup(func() { d.Close() })
	_, sess, err := d.Dial(ctx, rawURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	ctrl, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeU32Frame(ctrl, client.clientHelloRaw); err != nil {
		t.Fatal(err)
	}
	serverHello, err := readU32Frame(ctrl, e2eMaxHandshake)
	if err != nil {
		t.Fatalf("read server hello: %v", err)
	}
	clientAuth := client.finishHandshake(serverHello)
	if err := writeU32Frame(ctrl, clientAuth); err != nil {
		t.Fatal(err)
	}
	return sess, ctrl
}

func TestWTUnknownDeviceFailsAtClientAuth(t *testing.T) {
	base, agentPub, _ := startAuthTestAgent(t)
	pairingKey := make([]byte, 32)
	client := newE2ETestClient(t, agentPub, pairingKey, "cs_unknown", "attempt_unknown")
	sess, ctrl := dialWTE2E(t, base, client)
	defer sess.CloseWithError(0, "")
	// The server-hello was well-formed; failure happens only after client-auth.
	_ = ctrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if serverAuth, err := readU32Frame(ctrl, e2eMaxHandshake+32); err == nil {
		t.Fatalf("unknown device received server-auth: %x", serverAuth)
	}
}

func startSelectedWTSession(t *testing.T, base string, client *e2eTestClient) (*webtransport.Session, *webtransport.Stream) {
	t.Helper()
	sess, ctrl := dialWTE2E(t, base, client)
	serverAuth, err := readU32Frame(ctrl, e2eMaxHandshake+32)
	if err != nil {
		t.Fatalf("read server auth: %v", err)
	}
	client.verifyServerAuth(serverAuth)
	if err := writeU32Frame(ctrl, client.sealControl(client.selectionPayload())); err != nil {
		t.Fatal(err)
	}
	return sess, ctrl
}

func readWTControlJSON(t *testing.T, ctrl *webtransport.Stream, client *e2eTestClient) map[string]any {
	t.Helper()
	envelope, err := readU32Frame(ctrl, e2eMaxPlaintext+32)
	if err != nil {
		t.Fatalf("read control: %v", err)
	}
	payload := client.openControl(envelope)
	var msg map[string]any
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatalf("control JSON %s: %v", payload, err)
	}
	return msg
}

func TestWTPairedViewerStreams(t *testing.T) {
	base, agentPub, store := startAuthTestAgent(t)
	pairingKey := make([]byte, 32)
	for i := range pairingKey {
		pairingKey[i] = byte(i + 3)
	}
	client := newE2ETestClient(t, agentPub, pairingKey, "cs_wt_auth", "attempt_wt_auth")
	addE2ETestDevice(t, store, client)
	sess, ctrl := startSelectedWTSession(t, base, client)
	defer sess.CloseWithError(0, "")

	msg := readWTControlJSON(t, ctrl, client)
	if msg["type"] != "selected" {
		t.Fatalf("got %v, want selected", msg)
	}
	msg = readWTControlJSON(t, ctrl, client)
	if msg["type"] != "displays" {
		t.Fatalf("got %v, want displays", msg)
	}
	startPayload := []byte(`{"type":"start","display_id":0}`)
	if err := writeU32Frame(ctrl, client.sealControl(startPayload)); err != nil {
		t.Fatal(err)
	}
	msg = readWTControlJSON(t, ctrl, client)
	if msg["type"] != "started" {
		t.Fatalf("got %v, want started", msg)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	video, err := sess.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = video.SetReadDeadline(time.Now().Add(3 * time.Second))
	envelope, err := readU32Frame(video, e2eMaxPlaintext+32)
	if err != nil {
		t.Fatalf("read video envelope: %v", err)
	}
	record := client.openVideo(envelope)
	if len(record) < 13 {
		t.Fatalf("short video record %d", len(record))
	}
	n := binary.BigEndian.Uint32(record[9:13])
	if int(n) != len(record)-13 || record[0]&1 == 0 || !keyframe(record[13:]) {
		t.Fatalf("expected keyframe record flags=%#x len=%d payloadlen=%d", record[0], len(record), n)
	}
}

func TestWTUnauthenticatedHandshakeTimesOut(t *testing.T) {
	oldTimeout := wtE2EHandshakeTimeout
	wtE2EHandshakeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { wtE2EHandshakeTimeout = oldTimeout })
	base, _, _ := startAuthTestAgent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	d := &webtransport.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}}
	defer d.Close()
	_, sess, err := d.Dial(ctx, base, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer sess.CloseWithError(0, "test done")
	ctrl, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_ = ctrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := readU32Frame(ctrl, e2eMaxHandshake); err == nil {
		t.Fatal("unauthenticated WT stream unexpectedly produced data")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("unauthenticated WT handshake was not bounded by agent timeout; read error after %s", elapsed)
	}
}
