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

// wtHandler upgrades /wt requests. Application authorization is exclusively
// the paired distance-e2e-v1 handshake inside the first control stream.
func wtHandler(up *webtransport.Upgrader, auth *pairingService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		remote := r.RemoteAddr
		log.Printf("WT upgrade request from %s", remote)
		// The distance-e2e-v1 handshake inside the first control stream is the
		// only application authentication mechanism.
		s, err := up.Upgrade(w, r)
		if err != nil {
			log.Printf("WT upgrade failed from %s: %v", remote, err)
			w.WriteHeader(400)
			return
		}
		log.Printf("WT upgrade succeeded from %s", remote)
		go handleWTSessionForDevice(s, "")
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
	webAddr := flag.String("web", ":52022", "HTTPS API/WSS listen address (TCP)")
	httpAddr := flag.String("http", ":52021", "plaintext pairing API and encrypted WebSocket listen address (TCP; empty disables)")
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
	flag.Var(&allowOrigins, "allow-origin", "restrict WebTransport upgrades to this browser Origin (repeatable, e.g. https://distance.example.com); default allows any")
	configDirOverride := flag.String("config-dir", "", "agent config directory (default ~/.config/distancedesktop)")
	relayURL := flag.String("relay-url", "", "relay base URL (overrides relay.json; requires relay-host-id and enrollment token)")
	relayToken := flag.String("relay-enrollment-token", "", "relay enrollment token (prefer config-dir/relay.json mode 0600)")
	relayHostID := flag.String("relay-host-id", "", "relay-provisioned host_id")
	relayName := flag.String("relay-name", "", "host display name advertised to the relay")
	var relayOrigins stringList
	flag.Var(&relayOrigins, "relay-origin", "additional trusted relay origin for prepare-attempt data URLs (repeatable)")
	flag.Parse()
	cfgDir := chosenConfigDir(*configDirOverride)
	if inputMode != "on" && inputMode != "off" {
		log.Fatal("--input must be on or off")
	}
	inputEnabled = inputMode == "on"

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
	var nextCertHash func() []byte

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
		cm, err = newCertManagerMode(cfgDir, !*fingerprintOnly)
		if err != nil {
			log.Fatalf("cert manager: %v", err)
		}
		if *fingerprintOnly {
			fmt.Println(cm.FingerprintHex())
			return
		}
		spkiHash = certManagerSPKIHash(cm)
		certHash = certManagerCertHash(cm)
		nextCertHash = certManagerNextCertHash(cm)
		tlsConfig = cm.TLSConfig()
	}

	devices, err := loadOrCreateDeviceStore(deviceStorePath(cfgDir))
	if err != nil {
		log.Fatalf("device store: %v", err)
	}
	pairing := newPairingService(cfgDir, devices, spkiHash, certHash)
	deviceSessionValidator = func(deviceID string) bool {
		_, _, ok, err := devices.lookupDevice(deviceID)
		return err == nil && ok
	}
	enrollment, err := loadRelayEnrollment(cfgDir)
	if err != nil {
		log.Fatalf("relay enrollment: %v", err)
	}
	enrollment = applyRelayFlagOverrides(enrollment, *relayURL, *relayToken, *relayHostID, *relayName, relayOrigins)
	enrollmentConfigured := enrollment != nil && (enrollment.BaseURL != "" || enrollment.EnrollmentToken != "" || enrollment.HostID != "")
	enrolledHostID := ""
	if enrollmentConfigured {
		if err := validateRelayEnrollment(enrollment); err != nil {
			log.Fatalf("relay enrollment: %v", err)
		}
		enrolledHostID = enrollment.HostID
	}
	configureE2EIdentity(devices, enrolledHostID)

	stopAuditWatcher := startPairingAuditWatcher(cfgDir, 250*time.Millisecond, devices)
	defer stopAuditWatcher()

	wtUpgrader := &webtransport.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			// Pairing is an explicit cryptographic credential, not ambient
			// browser authority. Since the agent no longer embeds the viewer, a
			// self-hosted client is normally cross-origin; only restrict origins
			// when the operator explicitly configures them.
			if len(allowOrigins) == 0 {
				return true
			}
			origin := r.Header.Get("Origin")
			if origin == "" {
				return true
			}
			host := r.Host
			if origin == "https://"+host || origin == "http://"+host {
				return true
			}
			for _, allowed := range allowOrigins {
				if allowed == "*" || allowed == origin {
					return true
				}
			}
			log.Printf("WT upgrade rejected origin %q from %s", origin, r.RemoteAddr)
			return false
		},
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
	wtMux.HandleFunc("/wt", wtHandler(wtUpgrader, pairing))

	wtServer.H3.Handler = wtMux

	log.Printf("local IPs: %v", localIPs())
	log.Printf("viewers must pair with `distance-agent pair`; distance-e2e-v1 authenticates every transport")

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

	if *httpAddr != "" {
		go startPlaintextHTTP(*httpAddr, pairing, spkiHash, certHash, boundWTPort, cm != nil)
	}
	if *webAddr != "" {
		go startHTTPSAPI(*webAddr, tlsConfig, pairing, spkiHash, certHash, boundWTPort, cm != nil)
	}

	var relay *relayClient
	if enrollmentConfigured {
		endpoints := func() []map[string]any {
			return directEndpointAdvertisements(*addr, boundWTPort, *httpAddr, *webAddr, certHash, nextCertHash, cm != nil, enrollment.EndpointHints)
		}
		relay = newRelayClient(enrollment, pairing, endpoints)
		relay.transports = []string{"wt", "wrtc"}
		if *httpAddr != "" {
			relay.transports = append(relay.transports, "ws")
		}
		if *webAddr != "" {
			relay.transports = append(relay.transports, "wss")
		}
		go relay.run(context.Background())
	}
	if cm != nil {
		go certRotationLoop(cm, func() {
			if relay != nil {
				relay.CloseTunnelForReregister()
			}
		})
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
