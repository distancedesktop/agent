package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	certValidity        = 13 * 24 * time.Hour
	rotateBefore        = 7 * 24 * time.Hour
	advertiseNextBefore = 8 * 24 * time.Hour
)

type certEntry struct {
	Cert        tls.Certificate
	Fingerprint []byte
	NotAfter    time.Time
}

type certManager struct {
	mu      sync.RWMutex
	entries []certEntry
	next    *certEntry
	dir     string
}

func configDir() string {
	if v := os.Getenv("DISTANCE_CONFIG_DIR"); v != "" {
		return v
	}
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return filepath.Join(v, "distancedesktop")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "distancedesktop")
}

var tailscaleStatusJSON = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
}

type tailscaleStatus struct {
	Self struct {
		DNSName  string `json:"DNSName"`
		HostName string `json:"HostName"`
	} `json:"Self"`
	MagicDNSSuffix string `json:"MagicDNSSuffix"`
}

func tailscaleMagicDNSName() string {
	raw, err := tailscaleStatusJSON()
	if err != nil {
		return ""
	}
	var status tailscaleStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return ""
	}
	name := strings.TrimSuffix(strings.TrimSpace(status.Self.DNSName), ".")
	if name == "" && status.Self.HostName != "" && status.MagicDNSSuffix != "" {
		name = status.Self.HostName + "." + strings.TrimSuffix(status.MagicDNSSuffix, ".")
	}
	if validDNSName(name) {
		return strings.ToLower(name)
	}
	return ""
}

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func certificateDNSNames() []string {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "localhost"
	}
	names := []string{hostname, "localhost"}
	if magicDNS := tailscaleMagicDNSName(); magicDNS != "" {
		names = append(names, magicDNS)
	}
	seen := map[string]bool{}
	out := names[:0]
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func certHasDNSName(entry certEntry, want string) bool {
	if len(entry.Cert.Certificate) == 0 {
		return false
	}
	cert, err := x509.ParseCertificate(entry.Cert.Certificate[0])
	if err != nil {
		return false
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, want) {
			return true
		}
	}
	return false
}

func newCertManager(dir string) (*certManager, error) {
	return newCertManagerMode(dir, true)
}

func newCertManagerMode(dir string, rotateForMagicDNS bool) (*certManager, error) {
	cm := &certManager{dir: dir}
	os.MkdirAll(dir, 0700)

	certPath := filepath.Join(dir, "ec-cert.pem")
	keyPath := filepath.Join(dir, "ec-key.pem")
	prevCertPath := filepath.Join(dir, "ec-cert.previous.pem")
	prevKeyPath := filepath.Join(dir, "ec-key.previous.pem")

	for _, pair := range [][2]string{{certPath, keyPath}, {prevCertPath, prevKeyPath}} {
		if _, err := os.Stat(pair[0]); err == nil {
			if _, err := os.Stat(pair[1]); err == nil {
				entry, err := loadCert(pair[0], pair[1])
				if err == nil && time.Now().Before(entry.NotAfter) {
					cm.entries = append(cm.entries, entry)
				}
			}
		}
	}

	if len(cm.entries) == 0 {
		entry, err := cm.generate()
		if err != nil {
			return nil, err
		}
		cm.entries = append(cm.entries, entry)
	}

	if magicDNS := tailscaleMagicDNSName(); rotateForMagicDNS && magicDNS != "" && !certHasDNSName(cm.entries[0], magicDNS) {
		log.Printf("active cert is missing tailnet MagicDNS SAN %q; rotating", magicDNS)
		if _, err := cm.Rotate(); err != nil {
			return nil, fmt.Errorf("rotate cert for MagicDNS SAN: %w", err)
		}
	}

	log.Printf("loaded %d cert(s), active fingerprint: %s", len(cm.entries), cm.FingerprintHex())
	for i, e := range cm.entries {
		cert, _ := x509.ParseCertificate(e.Cert.Certificate[0])
		if cert != nil {
			log.Printf("  cert[%d]: DNS=%v IPs=%v expires=%s", i, cert.DNSNames, cert.IPAddresses, cert.NotAfter.Format(time.RFC3339))
		}
	}

	return cm, nil
}

func loadCert(certPath, keyPath string) (certEntry, error) {
	// Older agents wrote this key with the OS-default mode. Repair it when
	// loading rather than waiting up to a certificate lifetime for rotation.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return certEntry{}, fmt.Errorf("repair key permissions: %w", err)
	}
	if err := restrictTokenFile(keyPath); err != nil {
		return certEntry{}, fmt.Errorf("repair key permissions: %w", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return certEntry{}, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return certEntry{}, fmt.Errorf("no PEM block in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certEntry{}, err
	}
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return certEntry{}, err
	}
	fp := sha256.Sum256(block.Bytes)
	return certEntry{
		Cert:        tlsCert,
		Fingerprint: fp[:],
		NotAfter:    cert.NotAfter,
	}, nil
}

func (cm *certManager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: cm.getCertificate,
		NextProtos:     []string{"h3"},
	}
}

func (cm *certManager) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if len(cm.entries) == 0 {
		return nil, fmt.Errorf("no certificates available")
	}
	return &cm.entries[0].Cert, nil
}

func (cm *certManager) ActiveFingerprint() []byte {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if len(cm.entries) == 0 {
		return nil
	}
	return cm.entries[0].Fingerprint
}

// NextFingerprint returns the pre-generated replacement certificate fingerprint
// once rotation is planned. Generating it at least a day before activation lets
// enrolled relays advertise current and next hashes with overlap.
func (cm *certManager) NextFingerprint() []byte {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if len(cm.entries) == 0 {
		return nil
	}
	if !time.Now().Add(advertiseNextBefore).After(cm.entries[0].NotAfter) {
		return nil
	}
	if cm.next != nil && time.Now().Before(cm.next.NotAfter) {
		return append([]byte(nil), cm.next.Fingerprint...)
	}
	entry, err := cm.generateNext()
	if err != nil {
		log.Printf("next cert generation: %v", err)
		return nil
	}
	cm.next = &entry
	return append([]byte(nil), entry.Fingerprint...)
}

func (cm *certManager) NeedsNextAdvertisement() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return len(cm.entries) > 0 && cm.next == nil && time.Now().Add(advertiseNextBefore).After(cm.entries[0].NotAfter) && !time.Now().Add(rotateBefore).After(cm.entries[0].NotAfter)
}

func (cm *certManager) NeedsRotation() bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if len(cm.entries) == 0 {
		return true
	}
	return time.Now().Add(rotateBefore).After(cm.entries[0].NotAfter)
}

func (cm *certManager) FingerprintHex() string {
	fp := cm.ActiveFingerprint()
	if fp == nil {
		return ""
	}
	return fmt.Sprintf("%x", fp)
}

func (cm *certManager) Rotate() ([]byte, error) {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	certPath := filepath.Join(cm.dir, "ec-cert.pem")
	keyPath := filepath.Join(cm.dir, "ec-key.pem")
	prevCertPath := filepath.Join(cm.dir, "ec-cert.previous.pem")
	prevKeyPath := filepath.Join(cm.dir, "ec-key.previous.pem")
	nextCertPath := filepath.Join(cm.dir, "ec-cert.next.pem")
	nextKeyPath := filepath.Join(cm.dir, "ec-key.next.pem")

	if len(cm.entries) > 0 {
		_ = os.Remove(prevCertPath)
		_ = os.Remove(prevKeyPath)
		_ = os.Rename(certPath, prevCertPath)
		_ = os.Rename(keyPath, prevKeyPath)
	}

	var entry certEntry
	var err error
	if cm.next != nil && time.Now().Before(cm.next.NotAfter) {
		if renameErr := os.Rename(nextCertPath, certPath); renameErr != nil {
			err = renameErr
		} else if renameErr := os.Rename(nextKeyPath, keyPath); renameErr != nil {
			err = renameErr
		} else {
			entry = *cm.next
		}
		cm.next = nil
	} else {
		entry, err = cm.generate()
	}
	if err != nil {
		if len(cm.entries) > 0 {
			_ = os.Rename(prevCertPath, certPath)
			_ = os.Rename(prevKeyPath, keyPath)
		}
		return nil, err
	}
	_ = os.Remove(nextCertPath)
	_ = os.Remove(nextKeyPath)

	cm.entries = append([]certEntry{entry}, cm.entries...)
	cm.pruneLocked()

	return entry.Fingerprint, nil
}

func (cm *certManager) pruneLocked() {
	var keep []certEntry
	now := time.Now()
	for _, e := range cm.entries {
		if e.NotAfter.After(now) {
			keep = append(keep, e)
		} else {
			log.Printf("cert expired %v, dropping", e.NotAfter)
		}
	}
	cm.entries = keep
}

func (cm *certManager) generate() (certEntry, error) {
	return cm.generateAt(filepath.Join(cm.dir, "ec-cert.pem"), filepath.Join(cm.dir, "ec-key.pem"))
}

func (cm *certManager) generateNext() (certEntry, error) {
	return cm.generateAt(filepath.Join(cm.dir, "ec-cert.next.pem"), filepath.Join(cm.dir, "ec-key.next.pem"))
}

func (cm *certManager) generateAt(certPath, keyPath string) (certEntry, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certEntry{}, fmt.Errorf("ecdsa key: %w", err)
	}

	ips := []net.IP{{127, 0, 0, 1}, net.ParseIP("::1")}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok {
					if ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
						continue
					}
					ips = append(ips, ipnet.IP)
				}
			}
		}
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.Unix()),
		Subject:               pkix.Name{CommonName: "Distance Desktop"},
		NotBefore:             now,
		NotAfter:              now.Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              certificateDNSNames(),
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return certEntry{}, fmt.Errorf("create cert: %w", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}

	fp := sha256.Sum256(der)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return certEntry{}, fmt.Errorf("write cert: %w", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return certEntry{}, fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	if err := writePrivateFile(keyPath, keyPEM); err != nil {
		return certEntry{}, fmt.Errorf("write key: %w", err)
	}

	log.Printf("generated ECDSA P-256 cert valid until %s", tmpl.NotAfter.Format(time.RFC3339))

	return certEntry{
		Cert:        tlsCert,
		Fingerprint: fp[:],
		NotAfter:    tmpl.NotAfter,
	}, nil
}
