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

// endpointAdvertiseHosts returns the hosts a listener is actually bound to.
// Wildcard listeners use discovered LAN addresses; a specific address or
// hostname must not be expanded to unrelated interfaces.
func endpointAdvertiseHosts(listenAddr string, wildcardHosts []string) []string {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || host == "" {
		return append([]string(nil), wildcardHosts...)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return append([]string(nil), wildcardHosts...)
		}
		return []string{ip.String()}
	}
	if resolved, err := net.ResolveIPAddr("ip", host); err == nil && resolved.IP != nil {
		if resolved.IP.IsUnspecified() {
			return append([]string(nil), wildcardHosts...)
		}
		return []string{resolved.IP.String()}
	}
	return []string{host}
}

// directEndpointAdvertisements returns the endpoint metadata advertised in
// agent-register. Automatically discovered interfaces are LAN-scoped; public
// reachability must be an explicit operator endpoint hint.
func directEndpointAdvertisements(wtAddr string, wtPort int, httpAddr, webAddr string, certHash, nextCertHash func() []byte, includeCertPin bool, hints []relayEndpointHint) []map[string]any {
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
	lanIPs := localIPs()
	if wtPort > 0 {
		for _, host := range endpointAdvertiseHosts(wtAddr, lanIPs) {
			add("wt", fmt.Sprintf("https://%s/wt", net.JoinHostPort(host, fmt.Sprint(wtPort))), "lan", true)
		}
	}
	if port := portFromListenAddr(httpAddr); port > 0 {
		for _, host := range endpointAdvertiseHosts(httpAddr, lanIPs) {
			add("ws", fmt.Sprintf("ws://%s/ws", net.JoinHostPort(host, fmt.Sprint(port))), "lan", false)
		}
	}
	if port := portFromListenAddr(webAddr); port > 0 {
		for _, host := range endpointAdvertiseHosts(webAddr, lanIPs) {
			add("wss", fmt.Sprintf("wss://%s/ws", net.JoinHostPort(host, fmt.Sprint(port))), "lan", false)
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
