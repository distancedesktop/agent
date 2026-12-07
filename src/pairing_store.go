package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode"
)

var b64 = base64.RawURLEncoding

func deviceIDForPublicKey(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:16])
}

type pairedDevice struct {
	DeviceID    string   `json:"device_id"`
	Name        string   `json:"name"`
	Pubkey      string   `json:"pubkey"`
	SessionKey  string   `json:"session_key,omitempty"`
	SessionKeys []string `json:"session_keys,omitempty"`
	PairedAt    string   `json:"paired_at"`
	LastSeen    string   `json:"last_seen"`
}

type deviceStoreFile struct {
	IdentityPrivate string                  `json:"identity_private"`
	IdentityPublic  string                  `json:"identity_public"`
	Devices         map[string]pairedDevice `json:"devices"`
}

type deviceStoreLock struct {
	file *os.File
}

type deviceStore struct {
	mu   sync.Mutex
	path string
	file deviceStoreFile
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-private-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	// Restrict the temporary file before any secret bytes are written. This
	// matters on Windows, where the inherited ACL may otherwise be readable.
	if err := restrictTokenFile(tmpName); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return restrictTokenFile(path)
}

func readDeviceStoreFile(path string) (deviceStoreFile, ed25519.PrivateKey, ed25519.PublicKey, error) {
	var file deviceStoreFile
	b, err := os.ReadFile(path)
	if err != nil {
		return file, nil, nil, err
	}
	if err := checkTokenFile(path); err != nil {
		return file, nil, nil, err
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return file, nil, nil, fmt.Errorf("device store %s: %w", path, err)
	}
	privBytes, err := b64.DecodeString(file.IdentityPrivate)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return file, nil, nil, fmt.Errorf("device store %s: invalid identity private key", path)
	}
	pubBytes, err := b64.DecodeString(file.IdentityPublic)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return file, nil, nil, fmt.Errorf("device store %s: invalid identity public key", path)
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := ed25519.PublicKey(pubBytes)
	if !priv.Public().(ed25519.PublicKey).Equal(pub) {
		return file, nil, nil, fmt.Errorf("device store %s: identity key mismatch", path)
	}
	if file.Devices == nil {
		file.Devices = map[string]pairedDevice{}
	}
	return file, priv, pub, nil
}

func loadOrCreateDeviceStore(path string) (*deviceStore, error) {
	lock, err := lockDeviceStore(path)
	if err != nil {
		return nil, err
	}
	defer lock.unlock()

	file, priv, pub, err := readDeviceStoreFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		file = deviceStoreFile{
			IdentityPrivate: b64.EncodeToString(priv),
			IdentityPublic:  b64.EncodeToString(pub),
			Devices:         map[string]pairedDevice{},
		}
		data, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writePrivateFile(path, append(data, '\n')); err != nil {
			return nil, err
		}
	}
	return &deviceStore{path: path, file: file, priv: priv, pub: pub}, nil
}

func (s *deviceStore) saveLocked() error {
	data, err := json.MarshalIndent(s.file, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writePrivateFile(s.path, data)
}

// withFreshStore serializes against other agent/CLI processes, reloads the
// store, and then runs fn. The on-disk file is authoritative so revocation by
// a separate CLI process is never overwritten by this process's stale cache.
func (s *deviceStore) withFreshStore(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := lockDeviceStore(s.path)
	if err != nil {
		return err
	}
	defer lock.unlock()
	file, priv, pub, err := readDeviceStoreFile(s.path)
	if err != nil {
		return err
	}
	if !pub.Equal(s.pub) || !bytes.Equal(priv, s.priv) {
		return fmt.Errorf("device store %s: identity changed while agent was running", s.path)
	}
	s.file = file
	return fn()
}

func (s *deviceStore) deviceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return deviceIDForPublicKey(s.pub)
}

func stringSliceContains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func sanitizeDeviceName(name string) string {
	out := []rune{}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			out = append(out, '�')
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func (s *deviceStore) addDevice(pub ed25519.PublicKey, name string) (pairedDevice, error) {
	return s.addDeviceWithSessionKey(pub, name, nil)
}

func (s *deviceStore) addDeviceWithSessionKey(pub ed25519.PublicKey, name string, sessionKey []byte) (pairedDevice, error) {
	var d pairedDevice
	err := s.withFreshStore(func() error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		name = sanitizeDeviceName(name)
		if name == "" {
			name = "Unnamed device"
		}
		d = pairedDevice{
			DeviceID: deviceIDForPublicKey(pub),
			Name:     name,
			Pubkey:   b64.EncodeToString(pub),
			PairedAt: now,
			LastSeen: now,
		}
		if existing, ok := s.file.Devices[d.DeviceID]; ok {
			// One browser can pair the same agent through more than one address
			// (LAN, Tailscale, a changed IP). Those pairing records are distinct on
			// the client but share this device identity on the agent, so keep every
			// pairing instance's key instead of invalidating the other address.
			d.SessionKeys = append([]string(nil), existing.SessionKeys...)
			if existing.SessionKey != "" && !stringSliceContains(d.SessionKeys, existing.SessionKey) {
				d.SessionKeys = append([]string{existing.SessionKey}, d.SessionKeys...)
			}
		}
		if len(sessionKey) == 32 {
			encoded := b64.EncodeToString(sessionKey)
			if !stringSliceContains(d.SessionKeys, encoded) {
				d.SessionKeys = append(d.SessionKeys, encoded)
			}
		}
		if len(d.SessionKeys) > 0 {
			// Keep the original single-key field populated for stores read by the
			// first WebSocket transport implementation. New code uses SessionKeys.
			d.SessionKey = d.SessionKeys[0]
		}
		// Do not report a pairing successful when the revocation ledger is
		// unreadable: lookupDevice correctly refuses authentication in that
		// state, so the new device would otherwise be unusable immediately.
		if _, err := readRevokedDevices(filepath.Dir(s.path)); err != nil {
			return err
		}
		s.file.Devices[d.DeviceID] = d
		if err := s.saveLocked(); err != nil {
			return err
		}
		// Revocation markers are timestamped, so this cleanup is best-effort:
		// even a stale marker cannot make the newly saved pairing inactive.
		_ = clearDeviceRevoked(filepath.Dir(s.path), d.DeviceID)
		return nil
	})
	return d, err
}

func (s *deviceStore) lookupDevice(id string) (pairedDevice, ed25519.PublicKey, bool, error) {
	var d pairedDevice
	var pub ed25519.PublicKey
	found := false
	if err := s.withFreshStore(func() error {
		var ok bool
		d, ok = s.file.Devices[id]
		if !ok {
			return nil
		}
		revoked, err := readRevokedDevices(filepath.Dir(s.path))
		if err != nil {
			return err
		}
		if revokedAt, ok := revoked[id]; ok && revocationBlocksPairing(revokedAt, d.PairedAt) {
			found = false
			return nil
		}
		pubBytes, err := b64.DecodeString(d.Pubkey)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil
		}
		pub = ed25519.PublicKey(pubBytes)
		found = true
		return nil
	}); err != nil {
		return pairedDevice{}, nil, false, err
	}
	return d, pub, found, nil
}

func (s *deviceStore) touchDevice(id string) {
	_ = s.withFreshStore(func() error {
		d, ok := s.file.Devices[id]
		if !ok {
			return nil
		}
		d.LastSeen = time.Now().UTC().Format(time.RFC3339)
		s.file.Devices[id] = d
		return s.saveLocked()
	})
}

func (s *deviceStore) removeDevice(id string) (bool, error) {
	removed := false
	err := s.withFreshStore(func() error {
		_, ok := s.file.Devices[id]
		if !ok {
			return nil
		}
		// Mark first: a marker-write failure happens before the pairing is
		// committed as removed, so the CLI error is retryable. If the later
		// device-store write fails, the marker is fail-closed and a retry can
		// still complete the removal.
		if err := markDeviceRevoked(filepath.Dir(s.path), id); err != nil {
			return err
		}
		delete(s.file.Devices, id)
		if err := s.saveLocked(); err != nil {
			return err
		}
		removed = true
		return nil
	})
	return removed, err
}

func (s *deviceStore) listDevices() ([]pairedDevice, error) {
	var out []pairedDevice
	err := s.withFreshStore(func() error {
		out = make([]pairedDevice, 0, len(s.file.Devices))
		for _, d := range s.file.Devices {
			d.Name = sanitizeDeviceName(d.Name)
			out = append(out, d)
		}
		return nil
	})
	return out, err
}
