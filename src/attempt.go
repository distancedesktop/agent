package main

import "sync"

type attemptGroupKey struct {
	deviceID        string
	clientSessionID string
}

type attemptGroup struct {
	attemptID string
	owner     *subscriber
}

var (
	attemptGroupsMu sync.Mutex
	attemptGroups   = map[attemptGroupKey]attemptGroup{}
)

type attemptSelectionResult int

const (
	attemptSelected attemptSelectionResult = iota
	attemptSelectionDuplicate
	attemptSelectionConflict
	attemptSelectionInvalid
)

// commitAttemptSelection atomically commits the first valid selection for a
// (paired device identity, client_session_id) group. Retransmitting the same
// selection is idempotent; sibling attempts lose and are discarded.
func commitAttemptSelection(meta e2eSessionMeta, selClientSessionID, selAttemptID string, owner *subscriber) attemptSelectionResult {
	if meta.DeviceID == "" || meta.ClientSessionID == "" || meta.AttemptID == "" {
		return attemptSelectionInvalid
	}
	if selClientSessionID != meta.ClientSessionID || selAttemptID != meta.AttemptID {
		return attemptSelectionInvalid
	}
	key := attemptGroupKey{deviceID: meta.DeviceID, clientSessionID: meta.ClientSessionID}
	attemptGroupsMu.Lock()
	defer attemptGroupsMu.Unlock()
	if existing, ok := attemptGroups[key]; ok {
		if existing.attemptID == meta.AttemptID && existing.owner == owner {
			return attemptSelectionDuplicate
		}
		return attemptSelectionConflict
	}
	attemptGroups[key] = attemptGroup{attemptID: meta.AttemptID, owner: owner}
	return attemptSelected
}

func releaseAttemptSelection(meta e2eSessionMeta, owner *subscriber) {
	if meta.DeviceID == "" || meta.ClientSessionID == "" {
		return
	}
	key := attemptGroupKey{deviceID: meta.DeviceID, clientSessionID: meta.ClientSessionID}
	attemptGroupsMu.Lock()
	defer attemptGroupsMu.Unlock()
	if existing, ok := attemptGroups[key]; ok && existing.attemptID == meta.AttemptID && existing.owner == owner {
		delete(attemptGroups, key)
	}
}
