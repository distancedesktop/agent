package main

import (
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
)

var b64 = base64.RawURLEncoding

func deviceIDForPublicKey(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:16])
}

type pairedDevice struct {
	DeviceID string `json:"device_id"`
	Name     string `json:"name"`
	Pubkey   string `json:"pubkey"`
	PairedAt string `json:"paired_at"`
	LastSeen string `json:"last_seen"`
}

type deviceStoreFile struct {
	IdentityPrivate string                  `json:"identity_private"`
	IdentityPublic  string                  `json:"identity_public"`
	Devices         map[string]pairedDevice `json:"devices"`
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

func loadOrCreateDeviceStore(path string) (*deviceStore, error) {
	s := &deviceStore{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s.priv = priv
		s.pub = pub
		s.file = deviceStoreFile{
			IdentityPrivate: b64.EncodeToString(priv),
			IdentityPublic:  b64.EncodeToString(pub),
			Devices:         map[string]pairedDevice{},
		}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}
	if err := checkTokenFile(path); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.file); err != nil {
		return nil, fmt.Errorf("device store %s: %w", path, err)
	}
	privBytes, err := b64.DecodeString(s.file.IdentityPrivate)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("device store %s: invalid identity private key", path)
	}
	pubBytes, err := b64.DecodeString(s.file.IdentityPublic)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("device store %s: invalid identity public key", path)
	}
	s.priv = ed25519.PrivateKey(privBytes)
	s.pub = ed25519.PublicKey(pubBytes)
	if !s.priv.Public().(ed25519.PublicKey).Equal(s.pub) {
		return nil, fmt.Errorf("device store %s: identity key mismatch", path)
	}
	if s.file.Devices == nil {
		s.file.Devices = map[string]pairedDevice{}
	}
	return s, nil
}

func (s *deviceStore) saveLocked() error {
	data, err := json.MarshalIndent(s.file, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writePrivateFile(s.path, data)
}

func (s *deviceStore) deviceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return deviceIDForPublicKey(s.pub)
}

func (s *deviceStore) addDevice(pub ed25519.PublicKey, name string) (pairedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	d := pairedDevice{
		DeviceID: deviceIDForPublicKey(pub),
		Name:     name,
		Pubkey:   b64.EncodeToString(pub),
		PairedAt: now,
		LastSeen: now,
	}
	s.file.Devices[d.DeviceID] = d
	return d, s.saveLocked()
}

func (s *deviceStore) lookupDevice(id string) (pairedDevice, ed25519.PublicKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.file.Devices[id]
	if !ok {
		return pairedDevice{}, nil, false
	}
	pub, err := b64.DecodeString(d.Pubkey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return pairedDevice{}, nil, false
	}
	return d, ed25519.PublicKey(pub), true
}

func (s *deviceStore) touchDevice(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.file.Devices[id]
	if !ok {
		return
	}
	d.LastSeen = time.Now().UTC().Format(time.RFC3339)
	s.file.Devices[id] = d
	_ = s.saveLocked()
}

func (s *deviceStore) removeDevice(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.file.Devices[id]; !ok {
		return false
	}
	delete(s.file.Devices, id)
	_ = s.saveLocked()
	return true
}

func (s *deviceStore) listDevices() []pairedDevice {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]pairedDevice, 0, len(s.file.Devices))
	for _, d := range s.file.Devices {
		out = append(out, d)
	}
	return out
}
