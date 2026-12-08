package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/okdaichi/webtransport-go"
)

// sessionTransport is the small transport surface the session protocol needs.
// Every implementation is already inside an authenticated distance-e2e-v1
// channel; controlChannel and videoFrameWriter therefore carry plaintext
// application payloads while the transport owns encryption and framing.
type sessionTransport interface {
	Context() context.Context
	RemoteAddr() string
	AcceptControl() (controlChannel, error)
	OpenVideoStream() (videoFrameWriter, error)
	CloseWithError(code int, reason string) error
	E2EMetadata() e2eSessionMeta
}

type e2eSessionMeta struct {
	DeviceID        string
	HostID          string
	ClientSessionID string
	AttemptID       string
	Direct          bool
}

// wtE2EHandshakeTimeout bounds the unauthenticated phase of a WebTransport
// session. It is a variable so tests can use a short timeout.
var wtE2EHandshakeTimeout = 10 * time.Second

type controlChannel interface {
	ReadMessage() ([]byte, error)
	WriteMessage([]byte) error
	Close() error
}

type videoFrameWriter interface {
	WriteFrame([]byte) error
	Close() error
}

var (
	e2eDeviceStoreMu sync.RWMutex
	e2eDeviceStore   *deviceStore
	e2eEnrolledHost  string
)

func configureE2EIdentity(store *deviceStore, enrolledHostID string) {
	e2eDeviceStoreMu.Lock()
	defer e2eDeviceStoreMu.Unlock()
	e2eDeviceStore = store
	e2eEnrolledHost = enrolledHostID
	if store != nil {
		e2eAgentPrivateKey = store.priv
	}
}

func currentE2EIdentity() (*deviceStore, string) {
	e2eDeviceStoreMu.RLock()
	defer e2eDeviceStoreMu.RUnlock()
	return e2eDeviceStore, e2eEnrolledHost
}

func writeU32Frame(w io.Writer, payload []byte) error {
	if len(payload) > e2eMaxPlaintext+12+16+1 {
		return errors.New("frame too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeFrame(w, hdr[:]); err != nil {
		return err
	}
	return writeFrame(w, payload)
}

func readU32Frame(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > uint32(max) {
		return nil, fmt.Errorf("invalid frame length %d", n)
	}
	out := make([]byte, n)
	_, err := io.ReadFull(r, out)
	return out, err
}

type wtSessionTransport struct {
	sess   *webtransport.Session
	store  *deviceStore
	hostID string
	direct bool
	meta   e2eSessionMeta
}

func wrapWTSession(sess *webtransport.Session) sessionTransport {
	store, hostID := currentE2EIdentity()
	return &wtSessionTransport{sess: sess, store: store, hostID: hostID, direct: true}
}

func wrapRelayedWTSession(sess *webtransport.Session) sessionTransport {
	store, hostID := currentE2EIdentity()
	return &wtSessionTransport{sess: sess, store: store, hostID: hostID, direct: false}
}

func (t *wtSessionTransport) Context() context.Context { return t.sess.Context() }
func (t *wtSessionTransport) RemoteAddr() string       { return t.sess.RemoteAddr().String() }
func (t *wtSessionTransport) E2EMetadata() e2eSessionMeta {
	return t.meta
}

// AcceptControl accepts the first bidirectional stream and runs the complete
// distance-e2e-v1 server handshake on it before any application traffic.
func (t *wtSessionTransport) AcceptControl() (controlChannel, error) {
	handshakeTimer := time.AfterFunc(wtE2EHandshakeTimeout, func() {
		_ = t.sess.CloseWithError(0, "e2e handshake timeout")
	})
	defer handshakeTimer.Stop()
	stream, err := t.sess.AcceptStream(t.sess.Context())
	if err != nil {
		return nil, err
	}
	reader := bufio.NewReader(stream)
	handshakeDeadline := time.Now().Add(wtE2EHandshakeTimeout)
	_ = stream.SetReadDeadline(handshakeDeadline)
	_ = stream.SetWriteDeadline(handshakeDeadline)
	clientHelloRaw, err := readU32Frame(reader, e2eMaxHandshake)
	if err != nil {
		return nil, err
	}
	serverHelloRaw, hs, serverPriv, _, err := prepareE2EServerHello(clientHelloRaw, t.store, t.hostID, t.direct)
	if err != nil {
		return nil, err
	}
	defer clear(serverPriv)
	if err := writeU32Frame(stream, serverHelloRaw); err != nil {
		return nil, err
	}
	clientAuthEnvelope, err := readU32Frame(reader, e2eMaxHandshake+12+16+1)
	if err != nil {
		return nil, err
	}
	keys, serverAuthEnvelope, err := authenticateE2EClient(hs, serverPriv, clientAuthEnvelope)
	if err != nil {
		return nil, errE2EAuthentication
	}
	if err := writeU32Frame(stream, serverAuthEnvelope); err != nil {
		return nil, err
	}
	_ = stream.SetReadDeadline(time.Time{})
	_ = stream.SetWriteDeadline(time.Time{})
	t.meta = e2eSessionMeta{
		DeviceID:        hs.ClientHello.DeviceID,
		HostID:          hs.ClientHello.HostID,
		ClientSessionID: hs.ClientHello.ClientSessionID,
		AttemptID:       hs.ClientHello.AttemptID,
		Direct:          t.direct,
	}
	crypto := newE2ECrypto(keys)
	// The mutual key confirmation exchange consumed counter zero in each
	// control direction.
	crypto.controlRecv = 1
	crypto.controlSend = 1
	return &wtControlChannel{stream: stream, reader: reader, crypto: crypto}, nil
}

func (t *wtSessionTransport) OpenVideoStream() (videoFrameWriter, error) {
	stream, err := t.sess.OpenUniStream()
	if err != nil {
		return nil, err
	}
	return &wtVideoWriter{stream: stream}, nil
}

func (t *wtSessionTransport) CloseWithError(code int, reason string) error {
	return t.sess.CloseWithError(webtransport.SessionErrorCode(code), reason)
}

type wtControlChannel struct {
	stream *webtransport.Stream
	reader *bufio.Reader
	crypto *e2eCrypto
}

func (c *wtControlChannel) ReadMessage() ([]byte, error) {
	for {
		envelope, err := readU32Frame(c.reader, e2eMaxPlaintext+12+16+1)
		if err != nil {
			return nil, err
		}
		return c.crypto.openControl(envelope)
	}
}

func (c *wtControlChannel) WriteMessage(msg []byte) error {
	envelope, err := c.crypto.sealControl(msg)
	if err != nil {
		return err
	}
	_ = c.stream.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
	defer c.stream.SetWriteDeadline(time.Time{})
	return writeU32Frame(c.stream, envelope)
}

func (c *wtControlChannel) Close() error {
	if c.crypto != nil {
		if envelope, err := c.crypto.sealEndOfLane(e2eLaneControl); err == nil {
			_ = c.stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = writeU32Frame(c.stream, envelope)
			_ = c.stream.SetWriteDeadline(time.Time{})
		}
	}
	c.stream.Close()
	return nil
}

// wtVideoWriter is attached to its control channel's keys by startStream using
// attachVideoCrypto; until then it cannot send.
type wtVideoWriter struct {
	stream *webtransport.SendStream
	crypto *e2eCrypto
	once   sync.Once
}

func (w *wtVideoWriter) WriteFrame(frame []byte) error {
	if w.crypto == nil {
		return errors.New("video writer is not attached to e2e keys")
	}
	envelope, err := w.crypto.sealVideo(frame)
	if err != nil {
		return err
	}
	_ = w.stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	defer w.stream.SetWriteDeadline(time.Time{})
	return writeU32Frame(w.stream, envelope)
}

func (w *wtVideoWriter) Close() error {
	w.once.Do(func() {
		if w.crypto != nil {
			if envelope, err := w.crypto.sealEndOfLane(e2eLaneVideo); err == nil {
				_ = w.stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				_ = writeU32Frame(w.stream, envelope)
				_ = w.stream.SetWriteDeadline(time.Time{})
			}
		}
		w.stream.Close()
	})
	return nil
}

func attachVideoCrypto(video videoFrameWriter, ctrl controlChannel) {
	cryptoOf := func(c controlChannel) *e2eCrypto {
		switch ch := c.(type) {
		case *wtControlChannel:
			return ch.crypto
		case *wsControlChannel:
			return ch.crypto
		case *rtcControlChannel:
			return ch.crypto
		}
		return nil
	}
	keys := cryptoOf(ctrl)
	if keys == nil {
		return
	}
	switch v := video.(type) {
	case *wtVideoWriter:
		v.crypto = keys
	case *wsVideoWriter:
		v.crypto = keys
	case *rtcVideoWriter:
		v.crypto = keys
	}
}

var _ io.Writer = (*webtransport.SendStream)(nil)
