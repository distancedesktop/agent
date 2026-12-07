package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var pairingWindowMu sync.Mutex

const (
	pairingWindowLifetime = 5 * time.Minute
	pairingMaxAttempts    = 5
)

type pairingWindowFile struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expires_at"`
	Attempts  int    `json:"attempts"`
}

func pairingWindowPath(dir string) string {
	return filepath.Join(dir, "pairing-window.json")
}

func createPairingWindow(dir string) (string, time.Time, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", time.Time{}, err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", time.Time{}, err
	}
	expires := time.Now().Add(pairingWindowLifetime)
	w := pairingWindowFile{ID: hex.EncodeToString(idBytes), Code: code, ExpiresAt: expires.Unix()}
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return "", time.Time{}, err
	}
	if err := writePrivateFile(pairingWindowPath(dir), append(data, '\n')); err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

func loadPairingWindow(dir string) (*pairingWindowFile, error) {
	path := pairingWindowPath(dir)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var w pairingWindowFile
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Unix() >= w.ExpiresAt || w.Attempts >= pairingMaxAttempts {
		_ = os.Remove(path)
		return nil, errors.New("pairing window is closed")
	}
	if len(w.Code) != 6 || len(w.ID) != 32 {
		return nil, errors.New("invalid pairing window")
	}
	for _, r := range w.Code {
		if r < '0' || r > '9' {
			return nil, errors.New("invalid pairing window")
		}
	}
	return &w, nil
}

func recordPairingAttempt(dir string) int {
	path := pairingWindowPath(dir)
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var w pairingWindowFile
	if json.Unmarshal(b, &w) != nil {
		return 0
	}
	w.Attempts++
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return 0
	}
	_ = writePrivateFile(path, append(data, '\n'))
	if w.Attempts >= pairingMaxAttempts {
		_ = os.Remove(path)
	}
	return w.Attempts
}

func closePairingWindow(dir string) {
	_ = os.Remove(pairingWindowPath(dir))
}
