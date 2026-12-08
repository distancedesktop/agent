package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"distancedesktop/agent/src/backend"
	"distancedesktop/agent/src/input"
)

// startStream begins a video stream via the active backend and attaches the
// caller. Late-joiners attach to an existing stream.
func startStream(displayID, fps int, codec string, bitrate int, caller *subscriber) error {
	stateMu.Lock()
	b := activeBackend
	var geometry input.Geometry
	if state == nil {
		if b == nil {
			var err error
			b, err = backend.Get("captured")
			if err != nil {
				stateMu.Unlock()
				return err
			}
			activeBackend = b
		}
		stateMu.Unlock()
		geometry = displayGeometry(b, displayID)
		stateMu.Lock()
	}
	defer stateMu.Unlock()

	if state != nil {
		log.Printf("startStream: late-join, attaching to existing stream")
		videoStream, err := videoStreamForSubscriber(caller)
		if err != nil {
			return fmt.Errorf("video stream: %w", err)
		}
		state.subMu.Lock()
		caller.video = videoStream
		caller.needKey = true
		state.subscribers[caller] = struct{}{}
		subscriberCount := len(state.subscribers)
		state.subMu.Unlock()
		if kr, ok := state.stream.(backend.KeyframeRequester); ok {
			kr.RequestKeyframe()
		}
		log.Printf("startStream: late-join complete, now %d subscriber(s)", subscriberCount)
		return nil
	}

	req := backend.StartRequest{
		DisplayID: uint32(displayID),
		FPS:       fps,
		Codec:     codec,
		Bitrate:   bitrate,
	}
	startCtx, startCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer startCancel()
	stream, err := b.StartStream(startCtx, req)
	if err != nil {
		return fmt.Errorf("%s start-stream: %w", b.Name(), err)
	}
	log.Printf("backend %s: stream started %dx%d @ %dfps", b.Name(), stream.Width(), stream.Height(), stream.FPS())

	videoStream, err := videoStreamForSubscriber(caller)
	if err != nil {
		stream.Close()
		return fmt.Errorf("video stream: %w", err)
	}
	caller.video = videoStream

	pubCtx, pubCancel := context.WithCancel(context.Background())

	state = &streamState{
		stream:      stream,
		subscribers: make(map[*subscriber]struct{}),
		stopPub:     pubCancel,
		streamStart: time.Now(),
		owner:       caller,
		inputCh:     make(chan input.Event, 256),
		inputCtx:    pubCtx,
	}
	state.startInputWorkerLocked(pubCtx)

	state.subscribers[caller] = struct{}{}
	state.geometry = input.Geometry{Width: stream.Width(), Height: stream.Height()}
	if geometry.Width > 0 && geometry.Height > 0 {
		state.geometry = geometry
	}

	go publishStream(pubCtx, state)

	return nil
}

// videoStreamForSubscriber returns the session's single video lane, opening it
// on first use. A stop/end of capture does not end the lane; it remains
// available for a later start in the same end-to-end session.
func videoStreamForSubscriber(sub *subscriber) (videoFrameWriter, error) {
	if sub.video != nil {
		return sub.video, nil
	}
	videoStream, err := sub.sess.OpenVideoStream()
	if err != nil {
		return nil, err
	}
	attachVideoCrypto(videoStream, sub.ctrl)
	sub.video = videoStream
	return videoStream, nil
}

func displayGeometry(b backend.Backend, displayID int) input.Geometry {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	displays, err := b.ListDisplays(ctx)
	if err != nil {
		log.Printf("backend %s: display geometry: %v; using stream size at origin (0,0)", b.Name(), err)
		return input.Geometry{}
	}
	for _, d := range displays {
		if d.ID == uint32(displayID) {
			return input.Geometry{X: d.X, Y: d.Y, Width: d.Width, Height: d.Height}
		}
	}
	log.Printf("backend %s: display geometry: display %d not found; using stream size at origin (0,0)", b.Name(), displayID)
	return input.Geometry{}
}

// publishStream fans backend chunks out to all subscribers.
func publishStream(ctx context.Context, ss *streamState) {
	defer func() {
		stateMu.Lock()
		if state == ss {
			teardown()
		}
		stateMu.Unlock()
	}()
	fr := &framer{}
	publish := func(au []byte, key bool) {
		frame := encodeFrame(boolToByte(key), uint64(time.Since(ss.streamStart).Milliseconds()), au)
		ss.subMu.Lock()
		defer ss.subMu.Unlock()
		if ss.subscribers == nil {
			return
		}
		for sub := range ss.subscribers {
			if sub.video == nil {
				continue
			}
			if sub.needKey {
				if !key {
					continue
				}
				sub.needKey = false
			}
			if err := sub.video.WriteFrame(frame); err != nil {
				if errors.Is(err, errVideoDroppedBackpressure) {
					// The shared WebSocket transport drops non-key video before
					// assigning a counter. Hold this viewer until an IDR and ask the
					// encoder for one immediately, as required by the relay spec.
					sub.needKey = true
					if kr, ok := ss.stream.(backend.KeyframeRequester); ok {
						kr.RequestKeyframe()
					}
					continue
				}
				delete(ss.subscribers, sub)
				// A reliable video lane cannot recover after a failed or partial write:
				// its exact-next counter sequence is broken. End the whole session
				// rather than silently opening a second lane.
				_ = sub.sess.CloseWithError(0, "video lane write failed")
			}
		}
	}
	for chunk := range ss.stream.Chunks() {
		if ctx.Err() != nil {
			return
		}
		if chunk.Restart {
			log.Printf("publishStream: capture restarted; holding subscribers until next keyframe")
			ss.subMu.Lock()
			for sub := range ss.subscribers {
				sub.needKey = true
			}
			ss.subMu.Unlock()
			continue
		}
		if chunk.AccessUnit {
			publish(chunk.Data, chunk.Keyframe)
			continue
		}
		for _, au := range fr.Push(chunk.Data) {
			if ctx.Err() != nil {
				return
			}
			publish(au, keyframe(au))
		}
	}
	for _, au := range fr.Flush() {
		if ctx.Err() != nil {
			return
		}
		publish(au, keyframe(au))
	}
}

func writeFrame(w io.Writer, frame []byte) error {
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrNoProgress
		}
		frame = frame[n:]
	}
	return nil
}

func boolToByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func teardown() {
	if state == nil {
		return
	}
	ss := state
	if ss.input != nil {
		// Close releases held keys over Xlib; if the X server died without
		// anyone noticing yet, the first call into the dead connection
		// parks its goroutine in libX11's fatal-error path — so close on a
		// detached goroutine and don't wait forever rather than parking
		// teardown (and stateMu with it).
		closed := make(chan struct{})
		go func() {
			ss.input.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(250 * time.Millisecond):
			log.Printf("teardown: input close did not return; abandoning it")
		}
	}
	log.Printf("teardown: stopping stream")

	ss.subMu.Lock()
	subCount := len(ss.subscribers)
	for sub := range ss.subscribers {
		sendControlMsg(sub, map[string]string{"type": "stream-ended"})
	}
	log.Printf("teardown: closed %d subscriber(s)", subCount)
	ss.subscribers = nil
	ss.subMu.Unlock()

	if ss.stopPub != nil {
		ss.stopPub()
	}
	if ss.stream != nil {
		if err := ss.stream.Close(); err != nil {
			log.Printf("teardown: stream close: %v", err)
		}
	}

	state = nil
}
