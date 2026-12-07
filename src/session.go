package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"distancedesktop/agent/src/input"

	"github.com/okdaichi/webtransport-go"
)

type controlRequest struct {
	Type      string `json:"type"`
	DisplayID uint32 `json:"display_id,omitempty"`
	FPS       int    `json:"fps,omitempty"`
	Codec     string `json:"codec,omitempty"`
	Bitrate   int    `json:"bitrate,omitempty"`
	input.Event
}

func handleSession(wtSess *webtransport.Session) {
	handleSessionForDevice(wrapWTSession(wtSess), "")
}

func handleWTSessionForDevice(wtSess *webtransport.Session, deviceID string) {
	handleSessionForDevice(wrapWTSession(wtSess), deviceID)
}

func handleSessionForDevice(sess sessionTransport, deviceID string) {
	ctx := sess.Context()

	sub := &subscriber{sess: sess, deviceID: deviceID}
	registerDeviceSession(sub)
	defer unregisterDeviceSession(sub)

	remote := sess.RemoteAddr()
	log.Printf("session start from %s", remote)

	ctrl, err := sess.AcceptControl()
	if err != nil {
		log.Printf("session %s: accept control: %v", remote, err)
		return
	}
	sub.ctrl = ctrl
	log.Printf("session %s: control channel accepted", remote)

	stateMu.Lock()
	if state != nil {
		state.subMu.Lock()
		state.subscribers[sub] = struct{}{}
		log.Printf("session %s: subscribed to active stream", remote)
		state.subMu.Unlock()
	}
	stateMu.Unlock()

	defer func() {
		ctrl.Close()
		stateMu.Lock()
		leaveStream(sub)
		stateMu.Unlock()
		log.Printf("session %s: closed", remote)
	}()

	if displays, err := listDisplays(); err != nil {
		log.Printf("session %s: list-displays error: %v", remote, err)
	} else {
		log.Printf("session %s: pushing %d display(s)", remote, len(displays))
		sendControlMsg(sub, map[string]any{"type": "displays", "displays": displays})
	}

	log.Printf("session %s: entering control loop", remote)
	type msgResult struct {
		data []byte
		err  error
	}
	msgCh := make(chan msgResult, 8)
	go func() {
		for {
			data, err := ctrl.ReadMessage()
			msgCh <- msgResult{data: data, err: err}
			if err != nil {
				return
			}
		}
	}()

	for {
		var req controlRequest
		select {
		case res := <-msgCh:
			if res.err != nil {
				log.Printf("session %s: control read: %v", remote, res.err)
				return
			}
			if err := json.Unmarshal(res.data, &req); err != nil {
				log.Printf("session %s: control decode: %v", remote, err)
				sendControlMsg(sub, map[string]string{"type": "error", "message": "invalid control message"})
				continue
			}
		case <-ctx.Done():
			log.Printf("session %s: context cancelled while waiting for message: %v", remote, ctx.Err())
			return
		}

		if req.Type != "input" {
			log.Printf("session %s: received %s (display=%d fps=%d codec=%s bitrate=%d)", remote, req.Type, req.DisplayID, req.FPS, req.Codec, req.Bitrate)
		}

		switch req.Type {
		case "input":
			if err := injectInput(sub, req.Event); sub.reportInputError(err) {
				sendControlMsg(sub, map[string]string{"type": "error", "message": err.Error()})
			}
		case "list-displays":
			displays, err := listDisplays()
			if err != nil {
				log.Printf("session %s: list-displays error: %v", remote, err)
				sendControlMsg(sub, map[string]string{"type": "error", "message": err.Error()})
				continue
			}
			log.Printf("session %s: %d displays available", remote, len(displays))
			sendControlMsg(sub, map[string]any{"type": "displays", "displays": displays})

		case "start":
			if req.FPS == 0 {
				req.FPS = 60
			}
			if req.Codec == "" {
				req.Codec = "h264"
			}
			log.Printf("session %s: starting stream display=%d fps=%d codec=%s", remote, req.DisplayID, req.FPS, req.Codec)
			if err := startStream(int(req.DisplayID), req.FPS, req.Codec, req.Bitrate, sub); err != nil {
				log.Printf("session %s: start error: %v", remote, err)
				sendControlMsg(sub, map[string]string{"type": "error", "message": err.Error()})
				continue
			}
			stateMu.Lock()
			var w, h int
			if state != nil && state.stream != nil {
				w, h = state.stream.Width(), state.stream.Height()
			}
			stateMu.Unlock()
			log.Printf("session %s: stream started %dx%d", remote, w, h)
			sendControlMsg(sub, map[string]any{
				"type":   "started",
				"width":  w,
				"height": h,
				"codec":  req.Codec,
			})

		case "stop":
			log.Printf("session %s: stop requested", remote)
			stateMu.Lock()
			leaveStream(sub)
			stateMu.Unlock()
			sendControlMsg(sub, map[string]string{"type": "stopped"})

		default:
			log.Printf("session %s: unknown message type: %s", remote, req.Type)
			sendControlMsg(sub, map[string]string{"type": "error", "message": fmt.Sprintf("unknown type: %s", req.Type)})
		}
	}
}

// leaveStream detaches sub from the active stream. The stream is torn down
// for everyone else only when sub owns it or was its last subscriber.
// sub is removed before any teardown so teardown never writes to a session
// that is already gone. Caller must hold stateMu.
func leaveStream(sub *subscriber) {
	if state == nil {
		return
	}
	remote := sub.sess.RemoteAddr()
	state.subMu.Lock()
	_, subscribed := state.subscribers[sub]
	delete(state.subscribers, sub)
	if sub.video != nil {
		sub.video.Close()
		sub.video = nil
	}
	remaining := len(state.subscribers)
	state.subMu.Unlock()
	switch {
	case state.owner == sub:
		log.Printf("session %s: owner left, tearing down stream", remote)
		teardown()
	case subscribed && remaining == 0:
		log.Printf("session %s: last subscriber left, tearing down stream", remote)
		teardown()
	case subscribed:
		log.Printf("session %s: left stream, %d subscriber(s) remain", remote, remaining)
	}
}

func certRotationLoop(cm *certManager) {
	for {
		time.Sleep(1 * time.Hour)
		if !cm.NeedsRotation() {
			continue
		}
		fp, err := cm.Rotate()
		if err != nil {
			log.Printf("cert rotation: %v", err)
			continue
		}
		fpHex := fmt.Sprintf("%x", fp)
		log.Printf("cert rotated, new fingerprint: %s", fpHex)
		broadcastControlMsg(map[string]any{
			"type":        "fingerprint-refresh",
			"algorithm":   "sha-256",
			"fingerprint": fpHex,
		})
	}
}

func broadcastControlMsg(msg map[string]any) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if state == nil {
		return
	}
	state.subMu.Lock()
	defer state.subMu.Unlock()
	log.Printf("broadcast: %s to %d subscriber(s)", msg["type"], len(state.subscribers))
	for sub := range state.subscribers {
		sendControlMsg(sub, msg)
	}
}

func sendControlMsg(sub *subscriber, msg any) {
	if m, ok := msg.(map[string]any); ok {
		log.Printf("send to %s: %s", sub.sess.RemoteAddr(), m["type"])
	} else if m, ok := msg.(map[string]string); ok {
		log.Printf("send to %s: %s", sub.sess.RemoteAddr(), m["type"])
	}
	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("send to %s: marshal control: %v", sub.sess.RemoteAddr(), err)
		return
	}
	sub.ctrlMu.Lock()
	_ = sub.ctrl.WriteMessage(data)
	sub.ctrlMu.Unlock()
}
