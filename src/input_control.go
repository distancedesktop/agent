package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"distancedesktop/agent/src/input"
)

var inputEnabled = true
var newInjector = input.New

func (sub *subscriber) reportInputError(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	changed := message != sub.lastInputError
	sub.lastInputError = message
	return changed && message != ""
}

// injectInput queues one input event for the owner's stream. Injection
// itself runs on the stream's input worker: when the X server dies, the
// first call into the dead connection parks that goroutine inside libX11's
// fatal-error path, so it must be one the agent can afford to lose.
func injectInput(sub *subscriber, event input.Event) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	if state == nil || state.owner != sub {
		return nil
	}
	if !inputEnabled {
		return fmt.Errorf("input is disabled")
	}
	if state.input != nil && input.InjectorDead(state.input.Injector) {
		// The X server died: the worker is parked inside the dead
		// connection and both must be abandoned. Closing either would
		// re-enter libX11 on the dead connection.
		log.Printf("input: display server connection died; abandoning injector")
		state.input = nil
		state.inputTried = false
		state.inputErr = nil
		state.inputReconnect = true
		state.restartInputWorkerLocked()
	}
	if !state.inputTried {
		state.inputTried = true
		i, err := newInjector()
		state.inputErr = err
		if err != nil {
			log.Printf("input: %v", err)
		} else {
			state.input = input.NewController(i)
		}
	}
	if state.inputErr != nil {
		// Creation failures after a disconnect are transient (the display
		// server is down for a restart): retry, throttled.
		if state.inputReconnect && state.input == nil && time.Since(state.inputTryAt) > 500*time.Millisecond {
			state.inputTryAt = time.Now()
			i, err := newInjector()
			if err == nil {
				state.inputErr = nil
				state.input = input.NewController(i)
				log.Printf("input: injector reinitialized")
			}
		}
		return state.inputErr
	}
	select {
	case state.inputCh <- event:
	default: // flooded (e.g. while the display server is down): drop
	}
	return nil
}

// inputWorker applies queued input events. It is the only goroutine calling
// into the injector, so a dead display connection costs exactly this
// goroutine, which injectInput replaces on the next event.
func inputWorker(ctx context.Context, ss *streamState) {
	var lastErr string
	report := func(err error) {
		if err == nil {
			return
		}
		message := err.Error()
		if message == lastErr {
			return
		}
		lastErr = message
		if ss.owner != nil {
			sendControlMsg(ss.owner, map[string]string{"type": "error", "message": message})
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ss.inputCh:
			stateMu.Lock()
			ctrl := ss.input
			geometry := ss.geometry
			stateMu.Unlock()
			if ctrl == nil {
				continue
			}
			if err := ctrl.Handle(ev, geometry); err != nil {
				if errors.Is(err, input.ErrDisconnected) {
					log.Printf("input: %v", err)
				}
				report(err)
			}
		}
	}
}

// startInputWorkerLocked starts the stream's input worker. Caller holds stateMu.
func (ss *streamState) startInputWorkerLocked(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	ss.inputStop = cancel
	go inputWorker(ctx, ss)
}

// restartInputWorkerLocked retires the current worker generation (parked or
// not) and starts a fresh one, dropping events queued while the display
// server was down. Caller holds stateMu.
func (ss *streamState) restartInputWorkerLocked() {
	if ss.inputStop != nil {
		ss.inputStop()
	}
	for {
		select {
		case <-ss.inputCh:
		default:
			goto drained
		}
	}
drained:
	ss.startInputWorkerLocked(ss.inputCtx)
}
