package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

var errVideoDroppedBackpressure = errors.New("video dropped by websocket backpressure")

type wsVideoQueueItem struct {
	frame []byte
	end   bool
	done  chan error
}

func wsJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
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

func failWSHandshake(conn *websocket.Conn, message string) {
	// Do not introduce a plaintext application-message fallback after a failed
	// end-to-end handshake; the transport close is the external failure shape.
	_ = conn.Close(websocket.StatusPolicyViolation, message)
}

type wsSessionTransport struct {
	conn   *websocket.Conn
	crypto *e2eCrypto
	ctrl   *wsControlChannel
	ctx    context.Context
	cancel context.CancelFunc
	remote string
	meta   e2eSessionMeta

	writeMu        sync.Mutex
	videoQueue     chan wsVideoQueueItem
	videoOnce      sync.Once
	videoDone      chan struct{}
	videoCloseOnce sync.Once
	videoErrMu     sync.Mutex
	videoErr       error
}

func (s *wsSessionTransport) Context() context.Context { return s.ctx }
func (s *wsSessionTransport) RemoteAddr() string       { return s.remote }
func (s *wsSessionTransport) E2EMetadata() e2eSessionMeta {
	return s.meta
}

func (s *wsSessionTransport) AcceptControl() (controlChannel, error) {
	return s.ctrl, nil
}

func (s *wsSessionTransport) OpenVideoStream() (videoFrameWriter, error) {
	s.videoOnce.Do(func() {
		go s.videoWriterLoop()
	})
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

func (s *wsSessionTransport) writeBinary(ctx context.Context, data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.conn.Write(ctx, websocket.MessageBinary, data)
}

func (s *wsSessionTransport) setVideoErr(err error) {
	s.videoErrMu.Lock()
	s.videoErr = err
	s.videoErrMu.Unlock()
}

func (s *wsSessionTransport) getVideoErr() error {
	s.videoErrMu.Lock()
	defer s.videoErrMu.Unlock()
	return s.videoErr
}

func (s *wsSessionTransport) videoWriterLoop() {
	for {
		select {
		case item := <-s.videoQueue:
			if s.crypto == nil {
				if item.done != nil {
					item.done <- errors.New("video writer is not attached to e2e keys")
				}
				continue
			}
			var envelope []byte
			var err error
			if item.end {
				envelope, err = s.crypto.sealEndOfLane(e2eLaneVideo)
			} else {
				envelope, err = s.crypto.sealVideo(item.frame)
			}
			if err == nil {
				ctx, cancel := context.WithTimeout(s.ctx, 100*time.Millisecond)
				err = s.writeBinary(ctx, envelope)
				cancel()
			}
			if item.done != nil {
				item.done <- err
			}
			if item.end {
				return
			}
			if err != nil {
				s.setVideoErr(err)
				return
			}
		case <-s.videoDone:
			return
		case <-s.ctx.Done():
			return
		}
	}
}

type wsControlChannel struct {
	sess   *wsSessionTransport
	crypto *e2eCrypto
}

func (c *wsControlChannel) ReadMessage() ([]byte, error) {
	for {
		typ, envelope, err := c.sess.conn.Read(c.sess.ctx)
		if err != nil {
			return nil, err
		}
		if typ != websocket.MessageBinary {
			return nil, errors.New("expected encrypted binary websocket message")
		}
		if len(envelope) >= 4 && binary.BigEndian.Uint32(envelope[:4]) != e2eLaneControl {
			return nil, errors.New("unexpected video message from client")
		}
		return c.crypto.openControl(envelope)
	}
}

func (c *wsControlChannel) WriteMessage(msg []byte) error {
	envelope, err := c.crypto.sealControl(msg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.sess.ctx, 250*time.Millisecond)
	defer cancel()
	return c.sess.writeBinary(ctx, envelope)
}

func (c *wsControlChannel) Close() error {
	// Control is essential to the WebSocket session: once it ends, the shared
	// transport ends too. Send the lane-close marker best-effort first.
	if c.crypto != nil {
		if envelope, err := c.crypto.sealEndOfLane(e2eLaneControl); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			_ = c.sess.writeBinary(ctx, envelope)
			cancel()
		}
	}
	c.sess.close()
	return nil
}

type wsVideoWriter struct {
	sess   *wsSessionTransport
	crypto *e2eCrypto
}

func (w *wsVideoWriter) WriteFrame(frame []byte) error {
	if err := w.sess.getVideoErr(); err != nil {
		return err
	}
	keyframe := len(frame) > 0 && frame[0]&1 != 0
	if keyframe {
		// Recovering from a drop requires the IDR, so give it a short bounded
		// opportunity to enter the queue. Non-key video never waits.
		timer := time.NewTimer(100 * time.Millisecond)
		defer timer.Stop()
		select {
		case w.sess.videoQueue <- wsVideoQueueItem{frame: append([]byte(nil), frame...)}:
			return nil
		case <-timer.C:
			return errVideoDroppedBackpressure
		case <-w.sess.ctx.Done():
			return w.sess.ctx.Err()
		}
	}
	select {
	case w.sess.videoQueue <- wsVideoQueueItem{frame: append([]byte(nil), frame...)}:
		return nil
	default:
		return errVideoDroppedBackpressure
	}
}

func (w *wsVideoWriter) Close() error {
	// Video shares the WebSocket transport but is still a distinct e2e lane.
	// Queue its end-of-lane record behind already accepted video so counters and
	// bytes remain in order, then stop the writer. This does not close control.
	w.sess.videoCloseOnce.Do(func() {
		done := make(chan error, 1)
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case w.sess.videoQueue <- wsVideoQueueItem{end: true, done: done}:
			select {
			case <-done:
			case <-time.After(150 * time.Millisecond):
			case <-w.sess.ctx.Done():
			}
		case <-timer.C:
		case <-w.sess.ctx.Done():
		}
		timer.Stop()
		close(w.sess.videoDone)
	})
	return nil
}

// performE2EWebsocketServerHandshake runs the exact distance-e2e-v1 handshake
// on an already connected message-oriented websocket. It works for accepted
// direct sockets and outbound relay dial-back sockets alike.
func performE2EWebsocketServerHandshake(ctx context.Context, conn *websocket.Conn, store *deviceStore, enrolledHostID string, direct bool) (*e2eCrypto, e2eSessionMeta, error) {
	typ, clientHelloRaw, err := conn.Read(ctx)
	if err != nil {
		return nil, e2eSessionMeta{}, err
	}
	if typ != websocket.MessageText {
		return nil, e2eSessionMeta{}, errors.New("expected plaintext websocket client-hello")
	}
	serverHelloRaw, hs, serverPriv, _, err := prepareE2EServerHello(clientHelloRaw, store, enrolledHostID, direct)
	if err != nil {
		return nil, e2eSessionMeta{}, err
	}
	defer clear(serverPriv)
	if err := conn.Write(ctx, websocket.MessageText, serverHelloRaw); err != nil {
		return nil, e2eSessionMeta{}, err
	}
	typ, clientAuthEnvelope, err := conn.Read(ctx)
	if err != nil {
		return nil, e2eSessionMeta{}, err
	}
	if typ != websocket.MessageBinary {
		return nil, e2eSessionMeta{}, errE2EAuthentication
	}
	keys, serverAuthEnvelope, err := authenticateE2EClient(hs, serverPriv, clientAuthEnvelope)
	if err != nil {
		return nil, e2eSessionMeta{}, errE2EAuthentication
	}
	if err := conn.Write(ctx, websocket.MessageBinary, serverAuthEnvelope); err != nil {
		return nil, e2eSessionMeta{}, err
	}
	crypto := newE2ECrypto(keys)
	// client-auth consumed counter zero on the client-to-agent lane.
	crypto.controlRecv = 1
	// server-auth consumed counter zero on the agent-to-client control lane.
	crypto.controlSend = 1
	return crypto, e2eSessionMeta{
		DeviceID:        hs.ClientHello.DeviceID,
		HostID:          hs.ClientHello.HostID,
		ClientSessionID: hs.ClientHello.ClientSessionID,
		AttemptID:       hs.ClientHello.AttemptID,
		Direct:          direct,
	}, nil
}

// acceptEncryptedWebSocket upgrades /ws and runs distance-e2e-v1. There is no
// plaintext or ticket-only application fallback on this path.
func acceptEncryptedWebSocket(w http.ResponseWriter, r *http.Request, pairing *pairingService, wtPort int, certHash func() []byte, includeCertPin bool) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		log.Printf("WS upgrade rejected from %s: %v", r.RemoteAddr, err)
		return
	}
	conn.SetReadLimit(e2eMaxPlaintext + 64)

	handshakeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	store, hostID := currentE2EIdentity()
	crypto, meta, err := performE2EWebsocketServerHandshake(handshakeCtx, conn, store, hostID, true)
	cancel()
	if err != nil {
		failWSHandshake(conn, "websocket authentication failed")
		return
	}

	ctx, cancelSession := context.WithCancel(context.Background())
	sess := &wsSessionTransport{
		conn:       conn,
		crypto:     crypto,
		ctx:        ctx,
		cancel:     cancelSession,
		remote:     r.RemoteAddr,
		meta:       meta,
		videoQueue: make(chan wsVideoQueueItem, 2),
		videoDone:  make(chan struct{}),
	}
	sess.ctrl = &wsControlChannel{sess: sess, crypto: crypto}
	log.Printf("WS e2e session authenticated from %s device=%s", r.RemoteAddr, meta.DeviceID)
	go handleSessionForDevice(sess, meta.DeviceID)
}

func wsHandler(pairing *pairingService, wtPort int, certHash func() []byte, includeCertPin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		acceptEncryptedWebSocket(w, r, pairing, wtPort, certHash, includeCertPin)
	}
}

func newRelayedWSSessionTransport(conn *websocket.Conn, remote string, meta e2eSessionMeta, crypto *e2eCrypto) *wsSessionTransport {
	ctx, cancel := context.WithCancel(context.Background())
	sess := &wsSessionTransport{
		conn:       conn,
		crypto:     crypto,
		ctx:        ctx,
		cancel:     cancel,
		remote:     remote,
		meta:       meta,
		videoQueue: make(chan wsVideoQueueItem, 2),
		videoDone:  make(chan struct{}),
	}
	sess.ctrl = &wsControlChannel{sess: sess, crypto: crypto}
	return sess
}

func describeWSFrameLane(envelope []byte) string {
	if len(envelope) < 4 {
		return "short"
	}
	return fmt.Sprintf("lane-%d", binary.BigEndian.Uint32(envelope[:4]))
}
