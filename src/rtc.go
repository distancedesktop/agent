package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

type rtcDataMessage struct {
	data     []byte
	isString bool
}

var errRTCDataChannelClosed = errors.New("webrtc data channel closed")

type rtcDataPipe struct {
	dc           *webrtc.DataChannel
	incoming     chan rtcDataMessage
	open         chan struct{}
	openOnce     sync.Once
	closed       chan struct{}
	closeOnce    sync.Once
	writeMu      sync.Mutex
	lossTolerant bool
}

func newRTCDataPipe(dc *webrtc.DataChannel, lossTolerant bool) *rtcDataPipe {
	p := &rtcDataPipe{dc: dc, incoming: make(chan rtcDataMessage, 256), open: make(chan struct{}), closed: make(chan struct{}), lossTolerant: lossTolerant}
	dc.OnOpen(func() { p.openOnce.Do(func() { close(p.open) }) })
	dc.OnClose(func() { p.closeOnce.Do(func() { close(p.closed) }) })
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		data := append([]byte(nil), msg.Data...)
		if p.lossTolerant {
			select {
			case p.incoming <- rtcDataMessage{data: data, isString: msg.IsString}:
			default:
				// WebRTC video is explicitly loss-tolerant; bound memory rather
				// than growing an inbound queue when fragments are not consumed.
			}
			return
		}
		// Control is reliable and ordered. Blocking here applies backpressure
		// rather than silently dropping a control record.
		p.incoming <- rtcDataMessage{data: data, isString: msg.IsString}
	})
	return p
}

func (p *rtcDataPipe) waitOpen(ctx context.Context) error {
	select {
	case <-p.open:
		return nil
	case <-p.closed:
		return errRTCDataChannelClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *rtcDataPipe) read(ctx context.Context) (rtcDataMessage, error) {
	select {
	case msg := <-p.incoming:
		return msg, nil
	case <-p.closed:
		return rtcDataMessage{}, errRTCDataChannelClosed
	case <-ctx.Done():
		return rtcDataMessage{}, ctx.Err()
	}
}

func (p *rtcDataPipe) writeText(text []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.dc.SendText(string(text))
}

func (p *rtcDataPipe) writeBinary(data []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.dc.Send(data)
}

type rtcAnswerer struct {
	relaySessionID string
	attemptID      string
	createdAt      time.Time

	iceMu         sync.Mutex
	iceServers    []webrtc.ICEServer
	iceConfigured bool
	iceMalformed  bool

	pc        *webrtc.PeerConnection // protected by candidateMu
	transport *rtcSessionTransport
	closeOnce sync.Once

	candidateMu sync.Mutex
	pendingICE  []webrtc.ICECandidateInit
}

func newRTCAnswerer(_ *relayClient, relaySessionID, attemptID string) *rtcAnswerer {
	return &rtcAnswerer{relaySessionID: relaySessionID, attemptID: attemptID, createdAt: time.Now()}
}

// retainRelaySession reports whether signaling metadata must remain available
// for possible WebRTC trickle ICE. Pre-offer and still-connecting answerers are
// bounded; connected or temporarily disconnected peer connections may be
// long-lived, while terminal or canceled transports expire immediately.
func (r *rtcAnswerer) retainRelaySession(now time.Time) bool {
	r.candidateMu.Lock()
	transport := r.transport
	pc := r.pc
	r.candidateMu.Unlock()
	if transport != nil {
		select {
		case <-transport.ctx.Done():
			return false
		default:
		}
	}
	if pc != nil {
		switch pc.ConnectionState() {
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			return false
		case webrtc.PeerConnectionStateConnected, webrtc.PeerConnectionStateDisconnected:
			return true
		}
	}
	return now.Sub(r.createdAt) < 2*time.Minute
}

func (r *rtcAnswerer) setICEServers(raw any) {
	rawList, configured := raw.([]any)
	servers := make([]webrtc.ICEServer, 0, len(rawList))
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		server := webrtc.ICEServer{CredentialType: webrtc.ICECredentialTypePassword}
		switch urls := m["urls"].(type) {
		case string:
			server.URLs = []string{urls}
		case []any:
			for _, u := range urls {
				if s, ok := u.(string); ok {
					server.URLs = append(server.URLs, s)
				}
			}
		case []string:
			server.URLs = append([]string(nil), urls...)
		}
		server.Username = jsonString(m["username"])
		if credential, ok := m["credential"].(string); ok {
			server.Credential = credential
		}
		if len(server.URLs) > 0 {
			servers = append(servers, server)
		}
	}
	r.iceMu.Lock()
	r.iceServers = servers
	r.iceConfigured = configured
	r.iceMalformed = configured && len(rawList) > 0 && len(servers) == 0
	r.iceMu.Unlock()
}

func (r *rtcAnswerer) configuredICEServers() ([]webrtc.ICEServer, bool, bool) {
	r.iceMu.Lock()
	defer r.iceMu.Unlock()
	return append([]webrtc.ICEServer(nil), r.iceServers...), r.iceConfigured, r.iceMalformed
}

func (r *rtcAnswerer) Close() {
	r.closeOnce.Do(func() {
		r.candidateMu.Lock()
		transport := r.transport
		pc := r.pc
		r.candidateMu.Unlock()
		if transport != nil {
			transport.cancel()
		}
		if pc != nil {
			_ = pc.Close()
		}
	})
}

func boolPtr(v bool) *bool       { return &v }
func uint16Ptr(v uint16) *uint16 { return &v }

func (r *relayClient) answerRTCOffer(t *relayTunnel, msg map[string]any) error {
	attemptID := jsonString(msg["attempt_id"])
	relaySessionID := jsonString(msg["relay_session_id"])
	sdp := jsonString(msg["sdp"])
	if attemptID == "" || relaySessionID == "" || sdp == "" {
		return errors.New("rtc-offer missing relay_session_id, attempt_id, or sdp")
	}
	r.rtcMu.Lock()
	rtc := r.rtcs[attemptID]
	if rtc == nil {
		rtc = newRTCAnswerer(r, relaySessionID, attemptID)
		r.rtcs[attemptID] = rtc
	}
	r.rtcMu.Unlock()
	return rtc.Answer(t, sdp)
}

func (r *rtcAnswerer) Answer(t *relayTunnel, offerSDP string) error {
	servers, configured, malformed := r.configuredICEServers()
	if !configured || malformed {
		return errors.New("rtc-transports did not supply valid ICE servers")
	}
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{ICEServers: servers})
	if err != nil {
		return err
	}
	controlID := uint16(0)
	videoID := uint16(1)
	maxRetransmits := uint16(0)
	controlDC, err := pc.CreateDataChannel("control", &webrtc.DataChannelInit{
		Negotiated: boolPtr(true), ID: &controlID, Ordered: boolPtr(true),
	})
	if err != nil {
		_ = pc.Close()
		return err
	}
	videoDC, err := pc.CreateDataChannel("video", &webrtc.DataChannelInit{
		Negotiated: boolPtr(true), ID: &videoID, Ordered: boolPtr(false), MaxRetransmits: &maxRetransmits,
	})
	if err != nil {
		_ = pc.Close()
		return err
	}
	control := newRTCDataPipe(controlDC, false)
	video := newRTCDataPipe(videoDC, true)
	ctx, cancel := context.WithCancel(context.Background())
	r.candidateMu.Lock()
	r.transport = &rtcSessionTransport{
		ctx: ctx, cancel: cancel, pc: pc, controlPipe: control, videoPipe: video,
	}
	transport := r.transport
	r.candidateMu.Unlock()
	go func() {
		select {
		case <-control.closed:
			r.Close()
		case <-ctx.Done():
		}
	}()

	pc.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		out := map[string]any{
			"type":             "rtc-ice",
			"relay_session_id": r.relaySessionID,
			"attempt_id":       r.attemptID,
			"candidate":        "",
		}
		if candidate != nil {
			init := candidate.ToJSON()
			out["candidate"] = init.Candidate
			if init.SDPMid != nil {
				out["sdpMid"] = *init.SDPMid
			}
			if init.SDPMLineIndex != nil {
				out["sdpMLineIndex"] = *init.SDPMLineIndex
			}
			if init.UsernameFragment != nil {
				out["usernameFragment"] = *init.UsernameFragment
			}
		}
		_ = t.send(out)
	})
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		log.Printf("rtc attempt=%s connection state=%s", r.attemptID, state)
		if state == webrtc.PeerConnectionStateFailed || state == webrtc.PeerConnectionStateClosed {
			cancel()
		}
	})

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offerSDP}); err != nil {
		_ = pc.Close()
		return fmt.Errorf("set remote offer: %w", err)
	}
	r.candidateMu.Lock()
	pending := append([]webrtc.ICECandidateInit(nil), r.pendingICE...)
	r.pendingICE = nil
	r.candidateMu.Unlock()
	for _, init := range pending {
		if err := pc.AddICECandidate(init); err != nil {
			log.Printf("rtc attempt=%s queued remote ICE candidate: %v", r.attemptID, err)
		}
	}
	r.candidateMu.Lock()
	r.pc = pc
	r.candidateMu.Unlock()
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("create answer: %w", err)
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = pc.Close()
		return fmt.Errorf("set local answer: %w", err)
	}
	if err := t.send(map[string]any{
		"type":             "rtc-answer",
		"relay_session_id": r.relaySessionID,
		"attempt_id":       r.attemptID,
		"sdp":              answer.SDP,
	}); err != nil {
		_ = pc.Close()
		return fmt.Errorf("send rtc-answer: %w", err)
	}
	go handleSessionForDevice(transport, "")
	return nil
}

func (r *rtcAnswerer) AddRemoteCandidate(msg map[string]any) {
	candidate := jsonString(msg["candidate"])
	if candidate == "" {
		// An empty candidate is end-of-candidates, not an ICE candidate to parse.
		return
	}
	init := webrtc.ICECandidateInit{Candidate: candidate}
	if mid := jsonString(msg["sdpMid"]); mid != "" {
		init.SDPMid = &mid
	}
	if v, ok := msg["sdpMLineIndex"].(float64); ok {
		idx := uint16(v)
		init.SDPMLineIndex = &idx
	}
	if ufrag := jsonString(msg["usernameFragment"]); ufrag != "" {
		init.UsernameFragment = &ufrag
	}
	r.candidateMu.Lock()
	if r.pc == nil {
		if len(r.pendingICE) < 256 {
			r.pendingICE = append(r.pendingICE, init)
		}
		r.candidateMu.Unlock()
		return
	}
	pc := r.pc
	r.candidateMu.Unlock()
	if err := pc.AddICECandidate(init); err != nil {
		log.Printf("rtc attempt=%s remote ICE candidate: %v", r.attemptID, err)
	}
}

type rtcSessionTransport struct {
	ctx         context.Context
	cancel      context.CancelFunc
	pc          *webrtc.PeerConnection
	controlPipe *rtcDataPipe
	videoPipe   *rtcDataPipe
	meta        e2eSessionMeta
}

func (t *rtcSessionTransport) Context() context.Context { return t.ctx }
func (t *rtcSessionTransport) RemoteAddr() string       { return "webrtc" }
func (t *rtcSessionTransport) E2EMetadata() e2eSessionMeta {
	return t.meta
}

func (t *rtcSessionTransport) AcceptControl() (controlChannel, error) {
	openCtx, cancel := context.WithTimeout(t.ctx, 15*time.Second)
	defer cancel()
	if err := t.controlPipe.waitOpen(openCtx); err != nil {
		return nil, err
	}
	handshakeCtx, handshakeCancel := context.WithTimeout(t.ctx, 10*time.Second)
	defer handshakeCancel()
	msg, err := t.controlPipe.read(handshakeCtx)
	if err != nil {
		return nil, err
	}
	if !msg.isString || len(msg.data) > e2eMaxHandshake {
		return nil, errors.New("expected WebRTC text client-hello")
	}
	store, hostID := currentE2EIdentity()
	serverHelloRaw, hs, serverPriv, _, err := prepareE2EServerHello(msg.data, store, hostID, false)
	if err != nil {
		return nil, err
	}
	defer clear(serverPriv)
	if err := t.controlPipe.writeText(serverHelloRaw); err != nil {
		return nil, err
	}
	msg, err = t.controlPipe.read(handshakeCtx)
	if err != nil {
		return nil, err
	}
	if msg.isString {
		return nil, errE2EAuthentication
	}
	keys, serverAuthEnvelope, err := authenticateE2EClient(hs, serverPriv, msg.data)
	if err != nil {
		return nil, errE2EAuthentication
	}
	if err := t.controlPipe.writeBinary(serverAuthEnvelope); err != nil {
		return nil, err
	}
	crypto := newE2ECrypto(keys)
	crypto.controlRecv = 1
	crypto.controlSend = 1
	t.meta = e2eSessionMeta{
		DeviceID:        hs.ClientHello.DeviceID,
		HostID:          hs.ClientHello.HostID,
		ClientSessionID: hs.ClientHello.ClientSessionID,
		AttemptID:       hs.ClientHello.AttemptID,
		Direct:          false,
	}
	return &rtcControlChannel{pipe: t.controlPipe, crypto: crypto, ctx: t.ctx}, nil
}

func (t *rtcSessionTransport) OpenVideoStream() (videoFrameWriter, error) {
	openCtx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	defer cancel()
	if err := t.videoPipe.waitOpen(openCtx); err != nil {
		return nil, err
	}
	return &rtcVideoWriter{pipe: t.videoPipe}, nil
}

func (t *rtcSessionTransport) CloseWithError(_ int, reason string) error {
	t.cancel()
	return t.pc.Close()
}

type rtcControlChannel struct {
	pipe   *rtcDataPipe
	crypto *e2eCrypto
	ctx    context.Context
}

func (c *rtcControlChannel) ReadMessage() ([]byte, error) {
	for {
		msg, err := c.pipe.read(c.ctx)
		if err != nil {
			return nil, err
		}
		if msg.isString {
			return nil, errors.New("plaintext WebRTC control message after authentication")
		}
		payload, err := c.crypto.openControl(msg.data)
		if err != nil {
			return nil, err
		}
		return payload, nil
	}
}

func (c *rtcControlChannel) WriteMessage(msg []byte) error {
	envelope, err := c.crypto.sealControl(msg)
	if err != nil {
		return err
	}
	return c.pipe.writeBinary(envelope)
}

func (c *rtcControlChannel) Close() error {
	if c.crypto != nil {
		if envelope, err := c.crypto.sealEndOfLane(e2eLaneControl); err == nil {
			_ = c.pipe.writeBinary(envelope)
		}
	}
	return c.pipe.dc.Close()
}

type rtcVideoWriter struct {
	pipe   *rtcDataPipe
	crypto *e2eCrypto
	mu     sync.Mutex
	frame  uint32
	once   sync.Once
}

func (w *rtcVideoWriter) WriteFrame(frame []byte) error {
	if w.crypto == nil {
		return errors.New("webrtc video writer is not attached to e2e keys")
	}
	w.mu.Lock()
	frameID := w.frame
	w.frame++
	w.mu.Unlock()
	fragments, err := fragmentVideoRecord(frameID, frame, e2eVideoFragmentPayloadMax)
	if err != nil {
		return err
	}
	for _, fragment := range fragments {
		envelope, err := w.crypto.sealVideoFragment(fragment)
		if err != nil {
			return err
		}
		// 1024 bytes of fragment payload plus header, kind, nonce, tag, and SCTP
		// overhead remain comfortably inside common WebRTC message limits.
		if err := w.pipe.writeBinary(envelope); err != nil {
			return err
		}
	}
	return nil
}

func (w *rtcVideoWriter) Close() error {
	w.once.Do(func() {
		if w.crypto != nil {
			if envelope, err := w.crypto.sealEndOfLane(e2eLaneVideo); err == nil {
				_ = w.pipe.writeBinary(envelope)
			}
		}
		_ = w.pipe.dc.Close()
	})
	return nil
}
