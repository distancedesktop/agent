package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func resetAttemptGroupsForTest(t *testing.T) {
	t.Helper()
	attemptGroupsMu.Lock()
	attemptGroups = map[attemptGroupKey]attemptGroup{}
	attemptGroupsMu.Unlock()
	t.Cleanup(func() {
		attemptGroupsMu.Lock()
		attemptGroups = map[attemptGroupKey]attemptGroup{}
		attemptGroupsMu.Unlock()
	})
}

func TestAttemptSelectionAtomicIdempotentAndReleased(t *testing.T) {
	resetAttemptGroupsForTest(t)
	winner := e2eSessionMeta{DeviceID: "dev", ClientSessionID: "cs", AttemptID: "winner"}
	sibling := e2eSessionMeta{DeviceID: "dev", ClientSessionID: "cs", AttemptID: "sibling"}
	otherDevice := e2eSessionMeta{DeviceID: "other", ClientSessionID: "cs", AttemptID: "other"}
	winnerOwner := &subscriber{}
	siblingOwner := &subscriber{}
	otherOwner := &subscriber{}
	if got := commitAttemptSelection(winner, "cs", "winner", winnerOwner); got != attemptSelected {
		t.Fatalf("first selection=%v want selected", got)
	}
	if got := commitAttemptSelection(winner, "cs", "winner", winnerOwner); got != attemptSelectionDuplicate {
		t.Fatalf("retransmission on the same connection=%v want duplicate", got)
	}
	if got := commitAttemptSelection(winner, "cs", "winner", &subscriber{}); got != attemptSelectionConflict {
		t.Fatalf("duplicate connection for same attempt=%v want conflict", got)
	}
	if got := commitAttemptSelection(sibling, "cs", "sibling", siblingOwner); got != attemptSelectionConflict {
		t.Fatalf("sibling=%v want conflict", got)
	}
	if got := commitAttemptSelection(otherDevice, "cs", "other", otherOwner); got != attemptSelected {
		t.Fatalf("same client_session_id on another device must be independent: %v", got)
	}
	releaseAttemptSelection(winner, &subscriber{})
	if got := commitAttemptSelection(sibling, "cs", "sibling", siblingOwner); got != attemptSelectionConflict {
		t.Fatalf("non-owner release cleared selection; sibling=%v want conflict", got)
	}
	releaseAttemptSelection(winner, winnerOwner)
	if got := commitAttemptSelection(sibling, "cs", "sibling", siblingOwner); got != attemptSelected {
		t.Fatalf("sibling after winner close=%v want selected", got)
	}
}

func TestAttemptSelectionRejectsMismatchedIDs(t *testing.T) {
	resetAttemptGroupsForTest(t)
	meta := e2eSessionMeta{DeviceID: "dev", ClientSessionID: "cs", AttemptID: "attempt"}
	owner := &subscriber{}
	for _, tc := range [][2]string{{"wrong", "attempt"}, {"cs", "wrong"}, {"", "attempt"}, {"cs", ""}} {
		if got := commitAttemptSelection(meta, tc[0], tc[1], owner); got != attemptSelectionInvalid {
			t.Fatalf("selection %q/%q=%v want invalid", tc[0], tc[1], got)
		}
	}
}

type attemptSelectionTestControl struct {
	first  []byte
	writes chan []byte
}

func (c *attemptSelectionTestControl) ReadMessage() ([]byte, error) {
	if c.first != nil {
		msg := c.first
		c.first = nil
		return msg, nil
	}
	return nil, errors.New("no more control messages")
}
func (c *attemptSelectionTestControl) WriteMessage(msg []byte) error {
	select {
	case c.writes <- append([]byte(nil), msg...):
	default:
	}
	return nil
}
func (c *attemptSelectionTestControl) Close() error { return nil }

type attemptSelectionTestTransport struct {
	ctx    context.Context
	cancel context.CancelFunc
	meta   e2eSessionMeta
	ctrl   *attemptSelectionTestControl
	closed chan string
}

func (t *attemptSelectionTestTransport) Context() context.Context { return t.ctx }
func (t *attemptSelectionTestTransport) RemoteAddr() string       { return "attempt-test" }
func (t *attemptSelectionTestTransport) AcceptControl() (controlChannel, error) {
	return t.ctrl, nil
}
func (t *attemptSelectionTestTransport) OpenVideoStream() (videoFrameWriter, error) {
	return nil, errors.New("unused")
}
func (t *attemptSelectionTestTransport) CloseWithError(_ int, reason string) error {
	select {
	case t.closed <- reason:
	default:
	}
	t.cancel()
	return nil
}
func (t *attemptSelectionTestTransport) E2EMetadata() e2eSessionMeta { return t.meta }

func TestDuplicateAttemptConnectionIsRejectedAndTransportClosed(t *testing.T) {
	resetAttemptGroupsForTest(t)
	meta := e2eSessionMeta{DeviceID: "dev", ClientSessionID: "cs", AttemptID: "attempt"}
	winnerOwner := &subscriber{}
	if got := commitAttemptSelection(meta, "cs", "attempt", winnerOwner); got != attemptSelected {
		t.Fatalf("seed winner selection=%v", got)
	}
	selection, err := json.Marshal(map[string]string{"type": "select-attempt", "client_session_id": "cs", "attempt_id": "attempt"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	transport := &attemptSelectionTestTransport{
		ctx:    ctx,
		cancel: cancel,
		meta:   meta,
		ctrl:   &attemptSelectionTestControl{first: selection, writes: make(chan []byte, 4)},
		closed: make(chan string, 1),
	}
	done := make(chan struct{})
	go func() {
		handleSessionForDevice(transport, "")
		close(done)
	}()
	select {
	case reason := <-transport.closed:
		if reason != "attempt not selected" {
			t.Fatalf("close reason=%q", reason)
		}
	case <-time.After(time.Second):
		t.Fatal("duplicate attempt connection did not close transport")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("duplicate attempt session did not return")
	}
}
