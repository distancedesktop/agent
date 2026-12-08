package main

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"distancedesktop/agent/src/backend"
	"distancedesktop/agent/src/input"

	"github.com/okdaichi/webtransport-go"
)

type controlRequest struct {
	Type            string `json:"type"`
	DisplayID       uint32 `json:"display_id,omitempty"`
	FPS             int    `json:"fps,omitempty"`
	Codec           string `json:"codec,omitempty"`
	Bitrate         int    `json:"bitrate,omitempty"`
	ClientSessionID string `json:"client_session_id,omitempty"`
	AttemptID       string `json:"attempt_id,omitempty"`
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
	remote := sess.RemoteAddr()
	log.Printf("session start from %s", remote)

	ctrl, err := sess.AcceptControl()
	if err != nil {
		log.Printf("session %s: accept control/e2e handshake: %v", remote, err)
		_ = sess.CloseWithError(0, "e2e authentication failed")
		return
	}
	meta := sess.E2EMetadata()
	if deviceID == "" {
		deviceID = meta.DeviceID
	}
	sub := &subscriber{sess: sess, deviceID: deviceID, ctrl: ctrl}
	registerDeviceSession(sub)
	defer unregisterDeviceSession(sub)
	log.Printf("session %s: authenticated control channel accepted device=%s attempt=%s", remote, deviceID, meta.AttemptID)

	defer func() {
		stateMu.Lock()
		leaveStream(sub)
		stateMu.Unlock()
		if sub.video != nil {
			sub.video.Close()
			sub.video = nil
		}
		ctrl.Close()
		log.Printf("session %s: closed", remote)
	}()

	// Attempt selection is the first application control message. Until it is
	// committed, this attempt must not subscribe to media, accept input, or
	// allocate the exclusive streaming slot. Handshaked but unselected attempts
	// expire after five seconds.
	selectedCh := make(chan struct{})
	var selectedOnce sync.Once
	closeSelected := func() { selectedOnce.Do(func() { close(selectedCh) }) }
	expireTimer := time.AfterFunc(5*time.Second, func() {
		select {
		case <-selectedCh:
			return
		default:
			log.Printf("session %s: unselected attempt %s expired", remote, meta.AttemptID)
			_ = sess.CloseWithError(0, "attempt selection expired")
		}
	})
	defer expireTimer.Stop()
	defer closeSelected()
	defer releaseAttemptSelection(meta, sub)

	type msgResult struct {
		data []byte
		err  error
	}
	readSelection := make(chan msgResult, 1)
	go func() {
		data, err := ctrl.ReadMessage()
		readSelection <- msgResult{data: data, err: err}
	}()
	var selection struct {
		Type            string `json:"type"`
		ClientSessionID string `json:"client_session_id"`
		AttemptID       string `json:"attempt_id"`
	}
	select {
	case res := <-readSelection:
		if res.err != nil {
			log.Printf("session %s: select-attempt read: %v", remote, res.err)
			return
		}
		if err := json.Unmarshal(res.data, &selection); err != nil {
			log.Printf("session %s: select-attempt decode: %v", remote, err)
			return
		}
	case <-ctx.Done():
		return
	}
	result := attemptSelectionInvalid
	if selection.Type == "select-attempt" {
		result = commitAttemptSelection(meta, selection.ClientSessionID, selection.AttemptID, sub)
	}
	switch result {
	case attemptSelected, attemptSelectionDuplicate:
		expireTimer.Stop()
		closeSelected()
		sendControlMsg(sub, map[string]string{
			"type":              "selected",
			"client_session_id": selection.ClientSessionID,
			"attempt_id":        selection.AttemptID,
		})
		log.Printf("session %s: selected attempt %s", remote, selection.AttemptID)
	case attemptSelectionConflict:
		log.Printf("session %s: discarded sibling selection attempt=%s", remote, selection.AttemptID)
		sendControlMsg(sub, map[string]string{"type": "error", "message": "attempt not selected"})
		_ = sess.CloseWithError(0, "attempt not selected")
		return
	default:
		log.Printf("session %s: invalid first application message; want select-attempt", remote)
		sendControlMsg(sub, map[string]string{"type": "error", "message": "select-attempt required"})
		_ = sess.CloseWithError(0, "select-attempt required")
		return
	}

	stateMu.Lock()
	if state != nil {
		state.subMu.Lock()
		state.subscribers[sub] = struct{}{}
		log.Printf("session %s: subscribed to active stream", remote)
		state.subMu.Unlock()
	}
	stateMu.Unlock()

	if displays, err := listDisplays(); err != nil {
		log.Printf("session %s: list-displays error: %v", remote, err)
	} else {
		log.Printf("session %s: pushing %d display(s)", remote, len(displays))
		sendControlMsg(sub, map[string]any{"type": "displays", "displays": displays})
	}

	log.Printf("session %s: entering control loop", remote)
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

		// If the selected acknowledgement was lost, the client may retransmit
		// the identical selection on this same authenticated channel. It is an
		// idempotent session-setup message, not an unknown application message.
		if req.Type == "select-attempt" && req.ClientSessionID == meta.ClientSessionID && req.AttemptID == meta.AttemptID {
			sendControlMsg(sub, map[string]string{
				"type":              "selected",
				"client_session_id": req.ClientSessionID,
				"attempt_id":        req.AttemptID,
			})
			continue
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

		case "request-keyframe":
			stateMu.Lock()
			if state != nil && state.stream != nil {
				if kr, ok := state.stream.(backend.KeyframeRequester); ok {
					kr.RequestKeyframe()
				}
			}
			stateMu.Unlock()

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

func certRotationLoop(cm *certManager, rotated ...func()) {
	for {
		time.Sleep(1 * time.Hour)
		if cm.NeedsNextAdvertisement() {
			if fp := cm.NextFingerprint(); len(fp) == 32 {
				log.Printf("cert rotation planned, advertising next fingerprint: %x", fp)
				for _, callback := range rotated {
					if callback != nil {
						callback()
					}
				}
			}
			continue
		}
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
		for _, callback := range rotated {
			if callback != nil {
				callback()
			}
		}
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
	err = sub.ctrl.WriteMessage(data)
	sub.ctrlMu.Unlock()
	if err != nil {
		log.Printf("send to %s: control write failed: %v", sub.sess.RemoteAddr(), err)
		_ = sub.sess.CloseWithError(0, "control write failed")
	}
}
