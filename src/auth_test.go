package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"distancedesktop/agent/src/backend"
)

const testTicket = "test-auth-ticket-0123456789"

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

// startTestAgent serves the real /wt handler on a random UDP port and returns
// its base URL. One valid single-use ticket is pre-issued to a paired device.
func startTestAgent(t *testing.T) string {
	t.Helper()
	activeBackend = fakeBackend{}
	dir := t.TempDir()
	cm, err := newCertManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := store.addDevice(pub, "wt test client")
	if err != nil {
		t.Fatal(err)
	}
	spki := bytes.Repeat([]byte{7}, sha256.Size)
	certHash := bytes.Repeat([]byte{8}, sha256.Size)
	pairing := newPairingService(dir, store, func() []byte { return spki }, func() []byte { return certHash })
	pairing.mu.Lock()
	pairing.tickets[testTicket] = authTicket{deviceID: device.DeviceID, expires: time.Now().Add(time.Minute)}
	pairing.mu.Unlock()

	up := &webtransport.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc("/wt", wtHandler(up, pairing))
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
	})
	return "https://" + conn.LocalAddr().String() + "/wt"
}

func dial(t *testing.T, ctx context.Context, rawURL string, hdr http.Header) (*http.Response, *webtransport.Session, error) {
	t.Helper()
	d := &webtransport.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { d.Close() })
	return d.Dial(ctx, rawURL, hdr)
}

func TestUnauthenticatedViewerRejected(t *testing.T) {
	base := startTestAgent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for name, tc := range map[string]struct {
		url string
		hdr http.Header
	}{
		"no ticket":    {base, nil},
		"wrong ticket": {base + "?ticket=" + url.QueryEscape(testTicket+"x"), nil},
		"empty ticket": {base + "?ticket=", nil},
		"wrong bearer": {base, http.Header{"Authorization": {"Bearer nope"}}},
		"legacy token": {base + "?token=" + url.QueryEscape(testTicket), nil},
	} {
		t.Run(name, func(t *testing.T) {
			rsp, sess, err := dial(t, ctx, tc.url, tc.hdr)
			if err == nil {
				sess.CloseWithError(0, "")
				t.Fatal("upgrade succeeded without a valid authentication ticket")
			}
			if rsp == nil || rsp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("want 401, got rsp=%v err=%v", rsp, err)
			}
			if got := rsp.Header.Get("WWW-Authenticate"); got != `Bearer realm="distance"` {
				t.Fatalf("want Bearer challenge, got %q", got)
			}
		})
	}
}

func TestAuthenticatedViewerStreams(t *testing.T) {
	for name := range map[string]struct{}{"query ticket": {}, "bearer ticket": {}} {
		t.Run(name, func(t *testing.T) {
			base := startTestAgent(t)
			tcURL := base + "?ticket=" + url.QueryEscape(testTicket)
			var hdr http.Header
			if name == "bearer ticket" {
				tcURL = base
				hdr = http.Header{"Authorization": {"Bearer " + testTicket}}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rsp, sess, err := dial(t, ctx, tcURL, hdr)
			if err != nil {
				t.Fatalf("dial: rsp=%v err=%v", rsp, err)
			}
			defer sess.CloseWithError(0, "")

			ctrl, err := sess.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ctrl.Write([]byte(`{"type":"start","display_id":0}` + "\n")); err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			ctrl.SetReadDeadline(deadline)
			msgs := bufio.NewScanner(ctrl)
			var started bool
			for !started && msgs.Scan() {
				var m struct{ Type string }
				if err := json.Unmarshal(msgs.Bytes(), &m); err != nil {
					t.Fatalf("bad control message %q: %v", msgs.Text(), err)
				}
				started = m.Type == "started"
			}
			if !started {
				t.Fatalf("no started message: %v", msgs.Err())
			}

			video, err := sess.AcceptUniStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			video.SetReadDeadline(deadline)
			var recordHdr [13]byte
			if _, err := io.ReadFull(video, recordHdr[:]); err != nil {
				t.Fatalf("read video record: %v", err)
			}
			n := binary.BigEndian.Uint32(recordHdr[9:])
			payload := make([]byte, n)
			if _, err := io.ReadFull(video, payload); err != nil {
				t.Fatalf("read video payload: %v", err)
			}
			if recordHdr[0]&1 == 0 || !keyframe(payload) {
				t.Fatalf("expected a keyframe record, got flags=%#x payload=%x", recordHdr[0], payload)
			}

			stateMu.Lock()
			teardown()
			stateMu.Unlock()
		})
	}
}
