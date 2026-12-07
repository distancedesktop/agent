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

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the PAKE pairing exchange is cross-origin: it is a cryptographic
		// protocol with no cookies or ambient authority, and the standalone browser
		// client must reach it from its own origin. Agent metadata such as local
		// interface addresses remains same-origin rather than being readable by
		// unrelated websites.
		if strings.HasPrefix(r.URL.Path, "/pair/v1/") {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "content-type")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func fingerprintResponse(w http.ResponseWriter, r *http.Request, certHash func() []byte) {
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
}

// fingerprintHTTPHandler serves only the current certificate fingerprint as
// plaintext. It is intentionally unauthenticated: the fingerprint is a
// WebTransport connection parameter, not an authentication secret.
func fingerprintHTTPHandler(certHash func() []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/fingerprint", func(w http.ResponseWriter, r *http.Request) {
		fingerprintResponse(w, r, certHash)
	})
	return mux
}

func agentInfoResponse(w http.ResponseWriter, spkiHash, certHash func() []byte, wtPort int) {
	w.Header().Set("Content-Type", "application/json")
	fp := certHash()
	spki := spkiHash()
	json.NewEncoder(w).Encode(map[string]any{
		"fingerprint": fmt.Sprintf("%x", fp),
		"spki_hash":   fmt.Sprintf("%x", spki),
		"wt_port":     wtPort,
		"websocket":   true,
		"ips":         localIPs(),
	})
}

func agentAPIHandler(pairing *pairingService, spkiHash, certHash func() []byte, wtPort int, includeCertPin bool) http.Handler {
	mux := http.NewServeMux()
	if pairing != nil {
		pairing.registerPairingRoutes(mux)
	}
	mux.HandleFunc("/fingerprint", func(w http.ResponseWriter, r *http.Request) {
		fingerprintResponse(w, r, certHash)
	})
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		agentInfoResponse(w, spkiHash, certHash, wtPort)
	})
	mux.HandleFunc("/ws", wsHandler(pairing, wtPort, certHash, includeCertPin))
	return corsMiddleware(mux)
}

// startPlaintextHTTP serves the pairing API and encrypted WebSocket transport
// without TLS. This is the self-signed-agent path: browsers cannot pin a
// certificate for fetch or WebSocket, so the application protocol authenticates
// and encrypts the session with the key established by pairing.
func startPlaintextHTTP(addr string, pairing *pairingService, spkiHash, certHash func() []byte, wtPort int, includeCertPin bool) {
	srv := &http.Server{
		Addr:         addr,
		Handler:      agentAPIHandler(pairing, spkiHash, certHash, wtPort, includeCertPin),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  30 * time.Second,
	}
	log.Printf("plaintext pairing API and WS on http://%s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("plaintext endpoint: %v", err)
	}
}

// startWebUI serves the built distance-web single-page app (web/dist), the
// pairing API and the encrypted WebSocket transport over HTTPS. When the
// certificate is CA-trusted this is the WSS path; with the generated
// self-signed cert it remains useful after the browser cert click-through.
func startWebUI(addr string, baseTLSConfig *tls.Config, pairing *pairingService, spkiHash, certHash func() []byte, wtPort int, includeCertPin bool) {
	sub, err := fs.Sub(webDistFS, "web/dist")
	if err != nil {
		log.Fatalf("web ui: embed sub: %v", err)
	}
	fileServer := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	if pairing != nil {
		pairing.registerRoutes(mux)
	}
	mux.HandleFunc("/fingerprint", func(w http.ResponseWriter, r *http.Request) {
		fingerprintResponse(w, r, certHash)
	})
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		agentInfoResponse(w, spkiHash, certHash, wtPort)
	})
	mux.HandleFunc("/ws", wsHandler(pairing, wtPort, certHash, includeCertPin))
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

	tlsCfg := baseTLSConfig.Clone()
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	srv := &http.Server{
		Addr:         addr,
		Handler:      corsMiddleware(mux),
		TLSConfig:    tlsCfg,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	log.Printf("Web UI, pairing API and WSS on https://%s", addr)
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
