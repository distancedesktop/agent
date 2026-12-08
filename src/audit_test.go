package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type auditCapture struct {
	mu    sync.Mutex
	lines []string
}

func captureAuditLog(t *testing.T) *auditCapture {
	t.Helper()
	capture := &auditCapture{}
	old := auditLog
	auditLog = func(event string, kv ...any) {
		var b strings.Builder
		b.WriteString("event=")
		b.WriteString(event)
		for i := 0; i+1 < len(kv); i += 2 {
			b.WriteByte(' ')
			b.WriteString(strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(jsonOrString(kv[i]), "\n", "_"), "\r", "_")))
			b.WriteByte('=')
			b.WriteString(strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(jsonOrString(kv[i+1]), "\n", "_"), "\r", "_")))
		}
		capture.mu.Lock()
		capture.lines = append(capture.lines, b.String())
		capture.mu.Unlock()
	}
	t.Cleanup(func() { auditLog = old })
	return capture
}

func jsonOrString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (c *auditCapture) joined() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.lines, "\n")
}

func TestAuditLogsPairingLifecycleWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	spki := bytes.Repeat([]byte{7}, sha256.Size)
	certHash := bytes.Repeat([]byte{8}, sha256.Size)
	svc := newPairingService(dir, store, func() []byte { return spki }, func() []byte { return certHash })
	srv := startPairingHTTPServer(t, svc)
	capture := captureAuditLog(t)
	watcher := newPairingAuditWatcher(dir)

	code, _, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	watcher.poll(time.Now())
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if err := pairAttempt(t, srv.Client(), srv.URL, wrong, "attacker", false); err == nil {
		t.Fatal("wrong-code pairing succeeded")
	}
	closePairingWindow(dir)
	code, _, err = createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	device := pairTestDevice(t, srv.Client(), srv.URL, code, "audit client")
	removed, err := store.removeDevice(device.id)
	if err != nil || !removed {
		t.Fatalf("remove device: removed=%v err=%v", removed, err)
	}
	watcher.poll(time.Now())
	code, _, err = createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	pairTestDeviceWithKey(t, srv.Client(), srv.URL, code, device.name, device.pub, device.priv)

	logs := capture.joined()
	for _, want := range []string{
		"event=pairing_window_open",
		"event=pairing_attempt_failed",
		"event=pairing_success",
		"event=device_unpaired",
		"event=device_repaired",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("audit log missing %q:\n%s", want, logs)
		}
	}
	for _, secret := range []string{code, device.name} {
		if secret != "" && strings.Contains(logs, secret) {
			t.Fatalf("audit log contains secret or unnecessary sensitive value %q:\n%s", secret, logs)
		}
	}
}

func TestAuditLogsPairingWindowExpiry(t *testing.T) {
	dir := t.TempDir()
	capture := captureAuditLog(t)
	_, expires, err := createPairingWindow(dir)
	if err != nil {
		t.Fatal(err)
	}
	watcher := newPairingAuditWatcher(dir)
	watcher.poll(time.Now())
	watcher.poll(expires.Add(time.Second))
	logs := capture.joined()
	if !strings.Contains(logs, "event=pairing_window_open") || !strings.Contains(logs, "event=pairing_window_expired") {
		t.Fatalf("missing window open/expiry audit events:\n%s", logs)
	}
	if _, err := os.Stat(pairingWindowPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("expired window still exists: %v", err)
	}
}
