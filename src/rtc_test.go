package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

type fakeRelayControlConn struct {
	writes chan map[string]any
	ice    chan map[string]any
}

func (f *fakeRelayControlConn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var msg map[string]any
	if err := json.Unmarshal(data, &msg); err != nil {
		return err
	}
	ch := f.writes
	if msg["type"] == "rtc-ice" && f.ice != nil {
		ch = f.ice
	}
	select {
	case ch <- msg:
		return nil
	default:
		return errors.New("fake relay control queue full")
	}
}
func (f *fakeRelayControlConn) ReadJSON() ([]byte, error) { return nil, errors.New("unused") }
func (f *fakeRelayControlConn) Close() error              { return nil }

func negotiatedTestDataChannels(t *testing.T, pc *webrtc.PeerConnection) (*webrtc.DataChannel, *webrtc.DataChannel) {
	t.Helper()
	controlID := uint16(0)
	videoID := uint16(1)
	maxRetransmits := uint16(0)
	control, err := pc.CreateDataChannel("control", &webrtc.DataChannelInit{Negotiated: boolPtr(true), ID: &controlID, Ordered: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	video, err := pc.CreateDataChannel("video", &webrtc.DataChannelInit{Negotiated: boolPtr(true), ID: &videoID, Ordered: boolPtr(false), MaxRetransmits: &maxRetransmits})
	if err != nil {
		t.Fatal(err)
	}
	return control, video
}

func waitDataChannelOpen(t *testing.T, dc *webrtc.DataChannel) {
	t.Helper()
	opened := make(chan struct{})
	var once chan<- struct{} = opened
	dc.OnOpen(func() {
		select {
		case once <- struct{}{}:
		default:
		}
	})
	if dc.ReadyState() == webrtc.DataChannelStateOpen {
		return
	}
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatalf("data channel %s did not open", dc.Label())
	}
}

func TestWebRTCAnswererDatachannelsAndE2E(t *testing.T) {
	store, agentPub := makeE2ETestStore(t)
	configureE2EIdentity(store, "host_rtc_test")
	pairingKey := make([]byte, 32)
	for i := range pairingKey {
		pairingKey[i] = byte(i + 17)
	}
	client := newE2ETestClient(t, agentPub, pairingKey, "cs_rtc_test", "attempt_rtc_test")
	setE2ETestHostID(t, client, "host_rtc_test")
	addE2ETestDevice(t, store, client)

	api := webrtc.NewAPI()
	clientPC, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPC.Close()
	controlDC, _ := negotiatedTestDataChannels(t, clientPC)
	type incomingMsg struct {
		data     []byte
		isString bool
	}
	incoming := make(chan incomingMsg, 64)
	controlDC.OnMessage(func(msg webrtc.DataChannelMessage) {
		incoming <- incomingMsg{data: append([]byte(nil), msg.Data...), isString: msg.IsString}
	})

	fakeConn := &fakeRelayControlConn{writes: make(chan map[string]any, 64), ice: make(chan map[string]any, 64)}
	tunnel := &relayTunnel{conn: fakeConn}
	answerer := newRTCAnswerer(nil, "rs_rtc", "attempt_rtc_test")
	answerer.setICEServers([]any{})
	defer answerer.Close()

	clientPC.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		msg := map[string]any{"candidate": ""}
		if candidate != nil {
			init := candidate.ToJSON()
			msg["candidate"] = init.Candidate
			if init.SDPMid != nil {
				msg["sdpMid"] = *init.SDPMid
			}
			if init.SDPMLineIndex != nil {
				msg["sdpMLineIndex"] = float64(*init.SDPMLineIndex)
			}
			if init.UsernameFragment != nil {
				msg["usernameFragment"] = *init.UsernameFragment
			}
		}
		answerer.AddRemoteCandidate(msg)
	})
	answerDone := make(chan error, 1)
	go func() {
		for msg := range fakeConn.ice {
			{
				candidate := jsonString(msg["candidate"])
				if candidate == "" {
					continue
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
				_ = clientPC.AddICECandidate(init)
			}
		}
	}()

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientPC.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	go func() { answerDone <- answerer.Answer(tunnel, offer.SDP) }()

	var answerSDP string
	deadline := time.After(5 * time.Second)
	for answerSDP == "" {
		select {
		case msg := <-fakeConn.writes:
			if msg["type"] == "rtc-answer" {
				answerSDP = jsonString(msg["sdp"])
			}
		case err := <-answerDone:
			if err != nil {
				t.Fatalf("answerer: %v", err)
			}
		case <-deadline:
			t.Fatal("timed out waiting for rtc-answer")
		}
	}
	if err := clientPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: answerSDP}); err != nil {
		t.Fatal(err)
	}
	waitDataChannelOpen(t, controlDC)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	readMsg := func() incomingMsg {
		t.Helper()
		select {
		case msg := <-incoming:
			return msg
		case <-ctx.Done():
			t.Fatalf("timed out waiting for WebRTC control message: %v", ctx.Err())
			return incomingMsg{}
		}
	}
	if err := controlDC.SendText(string(client.clientHelloRaw)); err != nil {
		t.Fatal(err)
	}
	msg := readMsg()
	if !msg.isString {
		t.Fatal("server hello was not a text data-channel message")
	}
	clientAuth := client.finishHandshake(msg.data)
	if err := controlDC.Send(clientAuth); err != nil {
		t.Fatal(err)
	}
	msg = readMsg()
	if msg.isString {
		t.Fatal("server auth was not a binary data-channel message")
	}
	client.verifyServerAuth(msg.data)
	if err := controlDC.Send(client.sealControl(client.selectionPayload())); err != nil {
		t.Fatal(err)
	}
	msg = readMsg()
	payload := client.openControl(msg.data)
	var selected map[string]any
	if err := json.Unmarshal(payload, &selected); err != nil {
		t.Fatal(err)
	}
	if selected["type"] != "selected" || selected["attempt_id"] != "attempt_rtc_test" {
		t.Fatalf("bad WebRTC selected response: %v", selected)
	}

	if err := controlDC.Close(); err != nil {
		t.Fatal(err)
	}
	answerer.candidateMu.Lock()
	transport := answerer.transport
	answerer.candidateMu.Unlock()
	if transport == nil {
		t.Fatal("answerer transport missing")
	}
	select {
	case <-transport.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("closing the WebRTC control channel did not cancel the session transport")
	}
}

func TestRTCAnswererICEConfigurationValidation(t *testing.T) {
	missing := newRTCAnswerer(nil, "rs_missing", "attempt_missing")
	if _, configured, _ := missing.configuredICEServers(); configured {
		t.Fatal("missing ice_servers was treated as configured")
	}

	empty := newRTCAnswerer(nil, "rs_empty", "attempt_empty")
	empty.setICEServers([]any{})
	servers, configured, malformed := empty.configuredICEServers()
	if !configured || malformed || len(servers) != 0 {
		t.Fatalf("explicit empty ICE server list rejected: servers=%v configured=%v malformed=%v", servers, configured, malformed)
	}

	invalid := newRTCAnswerer(nil, "rs_invalid", "attempt_invalid")
	invalid.setICEServers([]any{map[string]any{"username": "no-urls"}})
	if _, configured, malformed = invalid.configuredICEServers(); !configured || !malformed {
		t.Fatalf("malformed ICE server list accepted: configured=%v malformed=%v", configured, malformed)
	}
}
