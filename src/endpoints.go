package main

import (
	"fmt"
	"net"
	"strings"
)

func portFromListenAddr(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil {
		return 0
	}
	return n
}

// directEndpointAdvertisements returns the endpoint metadata advertised in
// agent-register. Automatically discovered interfaces are LAN-scoped; public
// reachability must be an explicit operator endpoint hint.
func directEndpointAdvertisements(wtPort int, httpAddr, webAddr string, certHash, nextCertHash func() []byte, includeCertPin bool, hints []relayEndpointHint) []map[string]any {
	out := []map[string]any{}
	seen := map[string]struct{}{}
	add := func(transport, url, scope string, withHash bool) {
		if url == "" {
			return
		}
		key := transport + " " + url
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		endpoint := map[string]any{"transport": transport, "url": url, "scope": scope}
		if withHash && includeCertPin {
			if fp := certHash(); len(fp) == 32 {
				endpoint["cert_sha256"] = fmt.Sprintf("%x", fp)
			}
			if nextCertHash != nil {
				if fp := nextCertHash(); len(fp) == 32 {
					endpoint["next_cert_sha256"] = fmt.Sprintf("%x", fp)
				}
			}
		}
		out = append(out, endpoint)
	}
	for _, hint := range hints {
		add(hint.Transport, hint.URL, hint.Scope, hint.Transport == "wt")
	}
	for _, ip := range localIPs() {
		if wtPort > 0 {
			add("wt", fmt.Sprintf("https://%s/wt", net.JoinHostPort(ip, fmt.Sprint(wtPort))), "lan", true)
		}
		if port := portFromListenAddr(httpAddr); port > 0 {
			add("ws", fmt.Sprintf("ws://%s/ws", net.JoinHostPort(ip, fmt.Sprint(port))), "lan", false)
		}
		if port := portFromListenAddr(webAddr); port > 0 {
			add("wss", fmt.Sprintf("wss://%s/ws", net.JoinHostPort(ip, fmt.Sprint(port))), "lan", false)
		}
	}
	return out
}

func endpointTransportSupported(transport string) bool {
	switch strings.ToLower(transport) {
	case "wt", "ws", "wss":
		return true
	}
	return false
}
