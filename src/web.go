package main

import (
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

//go:embed web/dist
var webDistFS embed.FS

// startWebUI serves the built distance-web single-page app (web/dist) over
// HTTPS on :52022 and exposes /api/info for the viewer to auto-discover the
// agent fingerprint + IPs.
//
// HTTPS (not plaintext HTTP) is required so the page is a secure context and
// can open a WebTransport connection with a pinned self-signed certificate.

// fingerprintHTTPHandler serves only the current certificate fingerprint as
// plaintext. It is intentionally unauthenticated: the fingerprint is a
// WebTransport connection parameter, not an authentication secret, and clients
// need it after a certificate rotation makes their pinned TLS check fail.
func fingerprintHTTPHandler(certHash func() []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/fingerprint", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fp := certHash()
		if len(fp) != sha256.Size {
			http.Error(w, "fingerprint unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, fmt.Sprintf("%x", fp))
	})
	return mux
}

func startFingerprintHTTP(addr string, certHash func() []byte) {
	srv := &http.Server{
		Addr:         addr,
		Handler:      fingerprintHTTPHandler(certHash),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  30 * time.Second,
	}
	log.Printf("fingerprint endpoint on http://%s/fingerprint", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("fingerprint endpoint: %v", err)
	}
}

func startWebUI(addr string, cm *certManager, pairing *pairingService, wtPort int) {
	sub, err := fs.Sub(webDistFS, "web/dist")
	if err != nil {
		log.Fatalf("web ui: embed sub: %v", err)
	}
	fileServer := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	if pairing != nil {
		pairing.registerRoutes(mux)
	}
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		ips := localIPs()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"fingerprint": cm.FingerprintHex(),
			"spki_hash":   fmt.Sprintf("%x", certManagerSPKIHash(cm)()),
			"wt_port":     wtPort,
			"ips":         ips,
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// SPA fallback: known files are served directly, everything else falls
		// back to index.html so client-side routing works.
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "" {
			path = "index.html"
		}
		if _, statErr := fs.Stat(sub, path); statErr != nil {
			data, readErr := fs.ReadFile(sub, "index.html")
			if readErr != nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(data)
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	tlsCfg := &tls.Config{
		GetCertificate: cm.getCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		MinVersion:     tls.VersionTLS12,
	}
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		TLSConfig:    tlsCfg,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	log.Printf("Web UI on https://%s", addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		log.Printf("web ui: %v", err)
	}
}

func localIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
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
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					ips = append(ips, ip4.String())
				}
			}
		}
	}
	return ips
}
