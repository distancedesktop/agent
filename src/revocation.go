package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type revocationLedgerFile struct {
	Revoked map[string]string `json:"revoked"`
}

func revocationLedgerPath(dir string) string {
	return filepath.Join(dir, "revoked-devices.json")
}

func readRevokedDevices(dir string) (map[string]string, error) {
	b, err := os.ReadFile(revocationLedgerPath(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	var file revocationLedgerFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, err
	}
	if file.Revoked == nil {
		file.Revoked = map[string]string{}
	}
	return file.Revoked, nil
}

func writeRevokedDevices(dir string, revoked map[string]string) error {
	if len(revoked) == 0 {
		if err := os.Remove(revocationLedgerPath(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(revocationLedgerFile{Revoked: revoked}, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFile(revocationLedgerPath(dir), append(data, '\n'))
}

func markDeviceRevoked(dir, deviceID string) error {
	revoked, err := readRevokedDevices(dir)
	if err != nil {
		return err
	}
	revoked[deviceID] = time.Now().UTC().Format(time.RFC3339Nano)
	return writeRevokedDevices(dir, revoked)
}

// revocationBlocksPairing reports whether a revocation recorded at revokedAt
// applies to a pairing recorded at pairedAt. A re-pair after the revocation is
// a new pairing and remains valid even if cleanup of the old marker fails.
// Malformed timestamps are fail-closed while a marker exists.
func revocationBlocksPairing(revokedAt, pairedAt string) bool {
	revokedTime, err := time.Parse(time.RFC3339Nano, revokedAt)
	if err != nil {
		return true
	}
	pairedTime, err := time.Parse(time.RFC3339Nano, pairedAt)
	if err != nil {
		return true
	}
	return !pairedTime.After(revokedTime)
}

func clearDeviceRevoked(dir, deviceID string) error {
	revoked, err := readRevokedDevices(dir)
	if err != nil {
		return err
	}
	delete(revoked, deviceID)
	return writeRevokedDevices(dir, revoked)
}

func deviceWasRevoked(dir, deviceID string) bool {
	revoked, err := readRevokedDevices(dir)
	if err != nil {
		return false
	}
	_, ok := revoked[deviceID]
	return ok
}

var deviceSessionValidator func(deviceID string) bool

var (
	deviceSessionsMu    sync.Mutex
	deviceSessions      = map[string]map[*subscriber]struct{}{}
	activeRevocationsMu sync.RWMutex
	activeRevocations   = map[string]struct{}{}
)

func registerDeviceSession(sub *subscriber) {
	if sub.deviceID == "" {
		return
	}
	deviceSessionsMu.Lock()
	defer deviceSessionsMu.Unlock()
	subs := deviceSessions[sub.deviceID]
	if subs == nil {
		subs = map[*subscriber]struct{}{}
		deviceSessions[sub.deviceID] = subs
	}
	subs[sub] = struct{}{}
	if deviceSessionValidator != nil && !deviceSessionValidator(sub.deviceID) {
		_ = sub.sess.CloseWithError(0, "device unpaired")
	}
}

func deviceRevocationActive(deviceID string) bool {
	activeRevocationsMu.RLock()
	defer activeRevocationsMu.RUnlock()
	_, ok := activeRevocations[deviceID]
	return ok
}

func unregisterDeviceSession(sub *subscriber) {
	if sub.deviceID == "" {
		return
	}
	deviceSessionsMu.Lock()
	defer deviceSessionsMu.Unlock()
	subs := deviceSessions[sub.deviceID]
	if subs == nil {
		return
	}
	delete(subs, sub)
	if len(subs) == 0 {
		delete(deviceSessions, sub.deviceID)
	}
}

func closeDeviceSessions(deviceID string) int {
	deviceSessionsMu.Lock()
	subs := make([]*subscriber, 0, len(deviceSessions[deviceID]))
	for sub := range deviceSessions[deviceID] {
		subs = append(subs, sub)
	}
	deviceSessionsMu.Unlock()
	for _, sub := range subs {
		if sub.sess != nil {
			_ = sub.sess.CloseWithError(0, "device unpaired")
		}
	}
	return len(subs)
}

// revokeDeviceStreams detaches a device's video immediately. When the revoked
// device owns the stream, the stream ends for every viewer because its capture
// is owned by that device's session.
func revokeDeviceStreams(deviceID string) int {
	stateMu.Lock()
	defer stateMu.Unlock()
	if state == nil {
		return 0
	}

	state.subMu.Lock()
	matches := make([]*subscriber, 0, 1)
	for sub := range state.subscribers {
		if sub.deviceID == deviceID {
			matches = append(matches, sub)
		}
	}
	ownerRevoked := state.owner != nil && state.owner.deviceID == deviceID
	if ownerRevoked {
		state.subMu.Unlock()
		teardown()
		return len(matches)
	}
	for _, sub := range matches {
		delete(state.subscribers, sub)
		if sub.video != nil {
			sub.video.Close()
			sub.video = nil
		}
	}
	remaining := len(state.subscribers)
	state.subMu.Unlock()

	for _, sub := range matches {
		sendControlMsg(sub, map[string]string{"type": "stream-ended"})
	}
	if len(matches) > 0 && remaining == 0 {
		teardown()
	}
	return len(matches)
}

func enforceDeviceRevocation(deviceID string) (sessionsClosed, streamsEnded int) {
	streamsEnded = revokeDeviceStreams(deviceID)
	sessionsClosed = closeDeviceSessions(deviceID)
	return sessionsClosed, streamsEnded
}
