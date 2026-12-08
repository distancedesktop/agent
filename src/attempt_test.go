package main

import "testing"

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
	if got := commitAttemptSelection(winner, "cs", "winner"); got != attemptSelected {
		t.Fatalf("first selection=%v want selected", got)
	}
	if got := commitAttemptSelection(winner, "cs", "winner"); got != attemptSelectionDuplicate {
		t.Fatalf("retransmission=%v want duplicate", got)
	}
	if got := commitAttemptSelection(sibling, "cs", "sibling"); got != attemptSelectionConflict {
		t.Fatalf("sibling=%v want conflict", got)
	}
	if got := commitAttemptSelection(otherDevice, "cs", "other"); got != attemptSelected {
		t.Fatalf("same client_session_id on another device must be independent: %v", got)
	}
	releaseAttemptSelection(winner)
	if got := commitAttemptSelection(sibling, "cs", "sibling"); got != attemptSelected {
		t.Fatalf("sibling after winner close=%v want selected", got)
	}
}

func TestAttemptSelectionRejectsMismatchedIDs(t *testing.T) {
	resetAttemptGroupsForTest(t)
	meta := e2eSessionMeta{DeviceID: "dev", ClientSessionID: "cs", AttemptID: "attempt"}
	for _, tc := range [][2]string{{"wrong", "attempt"}, {"cs", "wrong"}, {"", "attempt"}, {"cs", ""}} {
		if got := commitAttemptSelection(meta, tc[0], tc[1]); got != attemptSelectionInvalid {
			t.Fatalf("selection %q/%q=%v want invalid", tc[0], tc[1], got)
		}
	}
}
