package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func mockTailscaleStatus(t *testing.T, status string) {
	t.Helper()
	old := tailscaleStatusJSON
	tailscaleStatusJSON = func() ([]byte, error) { return []byte(status), nil }
	t.Cleanup(func() { tailscaleStatusJSON = old })
}

func TestGeneratedKeyFileIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	if _, err := newCertManager(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "ec-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("ec-key.pem mode %04o, want 0600", fi.Mode().Perm())
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(dir, "ec-key.pem"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := newCertManager(dir); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(filepath.Join(dir, "ec-key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("existing ec-key.pem mode %04o was not repaired to 0600", fi.Mode().Perm())
		}
	}
}

func TestGeneratedCertIncludesTailscaleMagicDNS(t *testing.T) {
	mockTailscaleStatus(t, `{"Self":{"DNSName":"host.example-tailnet.ts.net."},"MagicDNSSuffix":"example-tailnet.ts.net"}`)
	dir := t.TempDir()
	cmNoRotate, err := newCertManagerMode(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmNoRotate.entries) != 1 {
		t.Fatalf("fingerprint-only load rotated cert chain to %d entries", len(cmNoRotate.entries))
	}
	cm, err := newCertManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cm.entries) == 0 || len(cm.entries[0].Cert.Certificate) == 0 {
		t.Fatal("no active certificate")
	}
	cert, err := x509.ParseCertificate(cm.entries[0].Cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	want := "host.example-tailnet.ts.net"
	for _, got := range cert.DNSNames {
		if got == want {
			return
		}
	}
	t.Fatalf("cert DNS SANs %v do not include %q", cert.DNSNames, want)
}

func TestExistingCertWithoutMagicDNSRotates(t *testing.T) {
	mockTailscaleStatus(t, `{"Self":{}}`)
	dir := t.TempDir()
	if _, err := newCertManager(dir); err != nil {
		t.Fatal(err)
	}
	tailscaleStatusJSON = func() ([]byte, error) {
		return []byte(`{"Self":{"DNSName":"host.example-tailnet.ts.net."},"MagicDNSSuffix":"example-tailnet.ts.net"}`), nil
	}
	cm, err := newCertManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !certHasDNSName(cm.entries[0], "host.example-tailnet.ts.net") {
		t.Fatal("existing cert was not rotated for the MagicDNS SAN")
	}
	if len(cm.entries) < 2 {
		t.Fatal("previous cert was not retained after rotation")
	}
	prevKey := filepath.Join(dir, "ec-key.previous.pem")
	if fi, err := os.Stat(prevKey); err != nil {
		t.Fatalf("previous key missing: %v", err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("previous key mode %04o is readable by others", fi.Mode().Perm())
	}
	if _, err := loadCert(filepath.Join(dir, "ec-cert.pem"), filepath.Join(dir, "ec-key.pem")); err != nil {
		t.Fatalf("active cert/key do not load after rotation: %v", err)
	}
	if block, _ := pem.Decode(mustReadFile(t, filepath.Join(dir, "ec-cert.previous.pem"))); block == nil {
		t.Fatal("previous cert is not valid PEM")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNextCertificateFingerprintAndPromotion(t *testing.T) {
	dir := t.TempDir()
	cm, err := newCertManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	active := append([]byte(nil), cm.ActiveFingerprint()...)
	cm.mu.Lock()
	cm.entries[0].NotAfter = time.Now().Add(7*24*time.Hour + 12*time.Hour)
	cm.mu.Unlock()
	next := cm.NextFingerprint()
	if len(next) != 32 {
		t.Fatal("planned rotation did not produce a next certificate fingerprint")
	}
	if string(next) == string(active) {
		t.Fatal("next fingerprint equals active fingerprint")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, "ec-key.next.pem")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("next key mode/missing: fi=%v err=%v", fi, err)
		}
	}
	cm.mu.Lock()
	cm.entries[0].NotAfter = time.Now().Add(6 * 24 * time.Hour)
	cm.mu.Unlock()
	rotated, err := cm.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if string(rotated) != string(next) {
		t.Fatal("rotation did not promote the advertised next certificate")
	}
	if got := cm.NextFingerprint(); len(got) != 0 && string(got) == string(next) {
		t.Fatal("promoted next certificate is still advertised as next")
	}
}
