package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"time"

	"github.com/okdaichi/webtransport-go"
)

// sessionTransport is the small transport surface the session protocol needs.
// WebTransport and the encrypted WebSocket fallback both implement it.
type sessionTransport interface {
	Context() context.Context
	RemoteAddr() string
	AcceptControl() (controlChannel, error)
	OpenVideoStream() (videoFrameWriter, error)
	CloseWithError(code int, reason string) error
}

type controlChannel interface {
	ReadMessage() ([]byte, error)
	WriteMessage([]byte) error
	Close() error
}

type videoFrameWriter interface {
	WriteFrame([]byte) error
	Close() error
}

type wtSessionTransport struct {
	sess *webtransport.Session
}

func wrapWTSession(sess *webtransport.Session) sessionTransport {
	return &wtSessionTransport{sess: sess}
}

func (t *wtSessionTransport) Context() context.Context { return t.sess.Context() }
func (t *wtSessionTransport) RemoteAddr() string       { return t.sess.RemoteAddr().String() }

func (t *wtSessionTransport) AcceptControl() (controlChannel, error) {
	stream, err := t.sess.AcceptStream(t.sess.Context())
	if err != nil {
		return nil, err
	}
	return &wtControlChannel{stream: stream, reader: bufio.NewReader(stream)}, nil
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
}

func (c *wtControlChannel) ReadMessage() ([]byte, error) {
	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(line), nil
}

func (c *wtControlChannel) WriteMessage(msg []byte) error {
	_ = c.stream.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
	defer c.stream.SetWriteDeadline(time.Time{})
	out := make([]byte, 0, len(msg)+1)
	out = append(out, msg...)
	out = append(out, '\n')
	return writeFrame(c.stream, out)
}

func (c *wtControlChannel) Close() error {
	c.stream.Close()
	return nil
}

type wtVideoWriter struct {
	stream *webtransport.SendStream
}

func (w *wtVideoWriter) WriteFrame(frame []byte) error {
	_ = w.stream.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	defer w.stream.SetWriteDeadline(time.Time{})
	return writeFrame(w.stream, frame)
}

func (w *wtVideoWriter) Close() error {
	w.stream.Close()
	return nil
}

var _ io.Writer = (*webtransport.SendStream)(nil)
