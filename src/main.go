package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"distancedesktop/agent/src/backend"
)

// backendOpts holds parsed --<backend> flag values.
type backendOpts struct {
	captured string
	sunshine string
	vnc      string
	rdp      string
}

// parseKV parses "k=v,k2=v2" style option strings.
func parseKV(s string) map[string]string {
	out := map[string]string{}
	if s == "" {
		return out
	}
	for _, part := range strings.Split(s, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 {
			out[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return out
}

// configureBackends builds the concrete backends from flags.
func configureBackends(o backendOpts) {
	if o.captured != "" {
		b, err := backend.Get("captured")
		if err != nil {
			log.Fatalf("%v", err)
		}
		cb := b.(*backend.CapturedBackend)
		for k, v := range parseKV(o.captured) {
			if k == "bin" {
				cb.Bin = v
				continue
			}
			if !json.Valid([]byte(v)) {
				q, _ := json.Marshal(v)
				v = string(q)
			}
			if cb.Props == nil {
				cb.Props = map[string]json.RawMessage{}
			}
			cb.Props[k] = json.RawMessage(v)
		}
	}
	for _, entry := range []struct {
		name string
		opts string
	}{
		{"sunshine", o.sunshine},
		{"vnc", o.vnc},
		{"rdp", o.rdp},
	} {
		if entry.opts == "" {
			continue
		}
		b, err := backend.Get(entry.name)
		if err != nil {
			log.Fatalf("%v", err)
		}
		addr := parseKV(entry.opts)["addr"]
		switch t := b.(type) {
		case *backend.SunshineBackend:
			t.Addr = addr
		case *backend.VNCBackend:
			t.Addr = addr
		case *backend.RDPBackend:
			t.Addr = addr
		}
	}
}

func requestTicket(r *http.Request) string {
	if t := r.URL.Query().Get("ticket"); t != "" {
		return t
	}
	if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// wtHandler upgrades /wt requests carrying a single-use authentication
// ticket. Legacy shared-token acceptance is explicit and disabled by default.
func wtHandler(up *webtransport.Upgrader, cm *certManager, auth *pairingService, legacyToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		remote := r.RemoteAddr
		log.Printf("WT upgrade request from %s", remote)
		allowed := auth != nil && auth.consumeTicket(requestTicket(r))
		if !allowed && legacyToken != "" {
			allowed = authorized(r, legacyToken)
		}
		if !allowed {
			log.Printf("WT upgrade rejected from %s: missing or invalid authentication ticket", remote)
			w.Header().Set("WWW-Authenticate", `Bearer realm="distance"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s, err := up.Upgrade(w, r)
		if err != nil {
			log.Printf("WT upgrade failed from %s: %v", remote, err)
			w.WriteHeader(400)
			return
		}
		log.Printf("WT upgrade succeeded from %s", remote)
		go handleSession(s, cm)
	}
}

// selectBackend resolves the requested backend, probing candidates in auto order.
func selectBackend(name string) backend.Backend {
	if name == "" || name == "auto" {
		for _, cand := range backend.Candidates() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, err := cand.Backend.ListDisplays(ctx)
			cancel()
			if err == nil {
				log.Printf("auto: selected backend %q", cand.Name)
				return cand.Backend
			}
			log.Printf("auto: %s unavailable: %v", cand.Name, err)
		}
		log.Fatalf("auto: no usable backend found")
	}
	b, err := backend.Get(name)
	if err != nil {
		log.Fatalf("%v", err)
	}
	return b
}

func main() {
	if runDeviceCommand(os.Args[1:]) {
		return
	}

	addr := flag.String("addr", ":52020", "WebTransport listen address (UDP)")
	webAddr := flag.String("web", ":52022", "Web UI listen address (TCP)")
	fingerprintOnly := flag.Bool("fingerprint", false, "print the SHA-256 fingerprint and exit")
	customCert := flag.String("cert", "", "TLS certificate path (ECDSA P-256 PEM)")
	customKey := flag.String("key", "", "TLS private key path (ECDSA P-256 PEM)")

	backendName := flag.String("backend", "auto", fmt.Sprintf("video backend: auto|%s", strings.Join(backend.Names(), "|")))
	var bopts backendOpts
	flag.StringVar(&bopts.captured, "captured", "", `captured backend opts: "bin=/path/to/captured,pipeline=kms_nvidia,video.encoder=h264_nvenc" (any captured property except video.codec)`)
	flag.StringVar(&bopts.sunshine, "sunshine", "", `sunshine backend opts: "addr=127.0.0.1:47989"`)
	flag.StringVar(&bopts.vnc, "vnc", "", `vnc backend opts: "addr=10.10.1.6:5901"`)
	flag.StringVar(&bopts.rdp, "rdp", "", `rdp backend opts: "addr=10.10.1.6:3389"`)
	dryRun := flag.Bool("dry-run", false, "list displays via the selected backend and exit")
	var inputMode string
	flag.StringVar(&inputMode, "input", "on", "host input injection: on|off")
	var allowOrigins stringList
	flag.Var(&allowOrigins, "allow-origin", "additional allowed browser Origin for WebTransport upgrades (repeatable, e.g. https://distance.example.com); \"*\" allows any")
	tokenFile := flag.String("token-file", "", "legacy viewer token file; generated on first run (default <config dir>/viewer-token)")
	printToken := flag.Bool("print-token", false, "print the legacy viewer token and exit")
	legacyTokenAuth := flag.Bool("legacy-token", false, "also accept the legacy shared viewer token for /wt (disabled by default)")
	configDirOverride := flag.String("config-dir", "", "agent config directory (default ~/.config/distancedesktop)")
	flag.Parse()
	cfgDir := chosenConfigDir(*configDirOverride)
	if inputMode != "on" && inputMode != "off" {
		log.Fatal("--input must be on or off")
	}
	inputEnabled = inputMode == "on"

	readViewerToken := func() string {
		path := *tokenFile
		if path == "" {
			path = filepath.Join(cfgDir, "viewer-token")
		}
		token, err := loadOrCreateToken(path)
		if err != nil {
			log.Fatalf("viewer token: %v", err)
		}
		return token
	}
	if *printToken {
		fmt.Println(readViewerToken())
		return
	}

	configureBackends(bopts)
	sel := selectBackend(*backendName)

	if *dryRun {
		displays, err := sel.ListDisplays(context.Background())
		if err != nil {
			log.Fatalf("dry-run: %v", err)
		}
		for _, d := range displays {
			fmt.Printf("display id=%d %dx%d @ (%d,%d) %.2fhz\n", d.ID, d.Width, d.Height, d.X, d.Y, d.RefreshRate)
		}
		return
	}

	// Remember the selection for the session handlers.
	activeBackend = sel

	var tlsConfig *tls.Config
	var cm *certManager
	var spkiHash func() []byte
	var certHash func() []byte

	if *customCert != "" && *customKey != "" {
		cer, err := tls.LoadX509KeyPair(*customCert, *customKey)
		if err != nil {
			log.Fatalf("load cert: %v", err)
		}
		if len(cer.Certificate) == 0 {
			log.Fatal("load cert: empty certificate chain")
		}
		spkiHash = staticCertSPKIHash(cer.Certificate[0])
		certHash = staticCertHash(cer.Certificate[0])
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cer},
			NextProtos:   []string{"h3"},
		}
	} else {
		var err error
		cm, err = newCertManager(cfgDir)
		if err != nil {
			log.Fatalf("cert manager: %v", err)
		}
		if *fingerprintOnly {
			fmt.Println(cm.FingerprintHex())
			return
		}
		spkiHash = certManagerSPKIHash(cm)
		certHash = certManagerCertHash(cm)
		tlsConfig = cm.TLSConfig()
	}

	devices, err := loadOrCreateDeviceStore(deviceStorePath(cfgDir))
	if err != nil {
		log.Fatalf("device store: %v", err)
	}
	pairing := newPairingService(cfgDir, devices, spkiHash, certHash)

	viewerToken := ""
	if *legacyTokenAuth {
		viewerToken = readViewerToken()
	}
	wtUpgrader := &webtransport.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				return true
			}
			host := r.Host
			if origin == "https://"+host || origin == "http://"+host {
				return true
			}
			if cm != nil && *webAddr != "" {
				_, webPort, _ := net.SplitHostPort(*webAddr)
				hostname, _, _ := net.SplitHostPort(host)
				if hostname == "" {
					hostname = host
				}
				allowedWebOrigin := "https://" + net.JoinHostPort(hostname, webPort)
				if origin == allowedWebOrigin {
					return true
				}
			}
			// Operator-supplied origins, for viewers hosted elsewhere (reverse
			// proxy, CDN, separate web deployment).
			for _, allowed := range allowOrigins {
				if allowed == "*" || allowed == origin {
					return true
				}
			}
			log.Printf("WT upgrade rejected origin %q from %s", origin, r.RemoteAddr)
			return false
		},
		ApplicationProtocols: []string{"moq-lite-04"}, // kept for legacy client compat
	}

	wtServer := &webtransport.Server{
		H3: &http3.Server{
			Addr:      *addr,
			TLSConfig: tlsConfig,
			QUICConfig: &quic.Config{
				// Fit Initial packets inside 1280-byte tunnel MTUs, including IP/UDP headers.
				InitialPacketSize: 1200,
				EnableDatagrams:   true,
			},
		},
	}

	wtMux := http.NewServeMux()

	pairing.registerRoutes(wtMux)
	wtMux.HandleFunc("/wt", wtHandler(wtUpgrader, cm, pairing, viewerToken))

	wtServer.H3.Handler = wtMux

	log.Printf("local IPs: %v", localIPs())
	log.Printf("viewers must pair with `distance-agent pair` and authenticate for a ticket")

	udpAddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		log.Fatalf("resolve udp: %v", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("listen udp %s: %v", *addr, err)
	}
	boundWTPort := udpAddr.Port
	if localAddr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
		boundWTPort = localAddr.Port
	}

	go func() {
		log.Printf("WebTransport on udp://%s", *addr)
		if err := wtServer.Serve(udpConn); err != nil {
			log.Fatalf("webtransport: %v", err)
		}
	}()

	if cm != nil {
		go certRotationLoop(cm)
		go startWebUI(*webAddr, cm, pairing, boundWTPort)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig

	stateMu.Lock()
	if state != nil {
		teardown()
	}
	stateMu.Unlock()
	wtServer.Close()
}
