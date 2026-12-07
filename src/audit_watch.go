package main

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

type pairingAuditWatcher struct {
	dir             string
	store           *deviceStore
	windowID        string
	seenRevocations map[string]struct{}
	seenMissing     map[string]struct{}
}

func newPairingAuditWatcher(dir string, stores ...*deviceStore) *pairingAuditWatcher {
	w := &pairingAuditWatcher{dir: dir, seenRevocations: map[string]struct{}{}, seenMissing: map[string]struct{}{}}
	if len(stores) > 0 {
		w.store = stores[0]
	}
	return w
}

func (w *pairingAuditWatcher) poll(now time.Time) {
	w.pollPairingWindow(now)
	w.pollRevocations()
	w.pollMissingSessionDevices()
}

func (w *pairingAuditWatcher) pollPairingWindow(now time.Time) {
	path := pairingWindowPath(w.dir)
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			w.windowID = ""
		}
		return
	}
	var window pairingWindowFile
	if err := json.Unmarshal(b, &window); err != nil {
		w.windowID = ""
		return
	}
	if window.ID == "" {
		return
	}
	if window.ID != w.windowID {
		auditLog("pairing_window_open", "expires_at", time.Unix(window.ExpiresAt, 0).UTC().Format(time.RFC3339))
		w.windowID = window.ID
	}
	if now.Unix() >= window.ExpiresAt {
		_ = os.Remove(path)
		auditLog("pairing_window_expired")
		w.windowID = ""
		return
	}
	if window.Attempts >= pairingMaxAttempts {
		_ = os.Remove(path)
		auditLog("pairing_window_closed", "reason", "attempt_limit")
		w.windowID = ""
	}
}

func (w *pairingAuditWatcher) pollRevocations() {
	revoked, err := readRevokedDevices(w.dir)
	if err != nil {
		return
	}
	current := map[string]struct{}{}
	currentDevices := map[string]struct{}{}
	for deviceID, revokedAt := range revoked {
		currentDevices[deviceID] = struct{}{}
		key := deviceID + "\x00" + revokedAt
		current[key] = struct{}{}
		if w.store != nil {
			if _, _, paired, err := w.store.lookupDevice(deviceID); err == nil && paired {
				continue
			}
		}
		if _, seen := w.seenRevocations[key]; seen {
			continue
		}
		auditLog("device_unpaired", "device_id", deviceID)
		sessions, streams := enforceDeviceRevocation(deviceID)
		if sessions > 0 {
			auditLog("device_sessions_closed", "device_id", deviceID, "count", sessions)
		}
		if streams > 0 {
			auditLog("device_streams_ended", "device_id", deviceID, "count", streams)
		}
	}
	w.seenRevocations = current
	activeRevocationsMu.Lock()
	activeRevocations = currentDevices
	activeRevocationsMu.Unlock()
}

// pollMissingSessionDevices is the fail-closed revocation path: even if the
// revocation marker cannot be written, a device absent from the authoritative
// store must not keep sessions it opened before unpairing.
func (w *pairingAuditWatcher) pollMissingSessionDevices() {
	if w.store == nil {
		return
	}
	deviceSessionsMu.Lock()
	ids := make([]string, 0, len(deviceSessions))
	for id := range deviceSessions {
		ids = append(ids, id)
	}
	deviceSessionsMu.Unlock()
	for _, id := range ids {
		_, _, ok, err := w.store.lookupDevice(id)
		if err == nil && ok {
			delete(w.seenMissing, id)
			continue
		}
		if _, seen := w.seenMissing[id]; !seen {
			auditLog("device_unpaired", "device_id", id)
			w.seenMissing[id] = struct{}{}
		}
		enforceDeviceRevocation(id)
		activeRevocationsMu.Lock()
		activeRevocations[id] = struct{}{}
		activeRevocationsMu.Unlock()
	}
}

func startPairingAuditWatcher(dir string, interval time.Duration, stores ...*deviceStore) func() {
	watcher := newPairingAuditWatcher(dir, stores...)
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		watcher.poll(time.Now())
		for {
			select {
			case <-ticker.C:
				watcher.poll(time.Now())
			case <-stop:
				return
			}
		}
	}()
	return func() { close(stop) }
}
