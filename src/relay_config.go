package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type relayEndpointHint struct {
	Transport string `json:"transport"`
	URL       string `json:"url"`
	Scope     string `json:"scope"`
}

type relayEnrollmentConfig struct {
	BaseURL         string              `json:"base_url"`
	EnrollmentToken string              `json:"enrollment_token"`
	HostID          string              `json:"host_id"`
	Name            string              `json:"name,omitempty"`
	RelayOrigins    []string            `json:"relay_origins,omitempty"`
	EndpointHints   []relayEndpointHint `json:"endpoint_hints,omitempty"`
}

func relayEnrollmentPath(configDir string) string {
	return filepath.Join(configDir, "relay.json")
}

func loadRelayEnrollment(configDir string) (*relayEnrollmentConfig, error) {
	path := relayEnrollmentPath(configDir)
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if err := checkTokenFile(path); err != nil {
		return nil, fmt.Errorf("relay enrollment %s must be mode 0600: %w", path, err)
	}
	var cfg relayEnrollmentConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("relay enrollment %s: %w", path, err)
	}
	return &cfg, nil
}

func normalizeRelayBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "wss" {
		u.Scheme = "https"
	}
	if u.Scheme != "https" {
		return "", errors.New("relay base URL must use https (or wss)")
	}
	if u.Host == "" {
		return "", errors.New("relay base URL missing host")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func applyRelayFlagOverrides(cfg *relayEnrollmentConfig, baseURL, token, hostID, name string, extraOrigins stringList) *relayEnrollmentConfig {
	if cfg == nil {
		cfg = &relayEnrollmentConfig{}
	}
	if baseURL != "" {
		cfg.BaseURL = baseURL
	}
	if token != "" {
		cfg.EnrollmentToken = token
	}
	if hostID != "" {
		cfg.HostID = hostID
	}
	if name != "" {
		cfg.Name = name
	}
	for _, origin := range extraOrigins {
		if !stringSliceContains(cfg.RelayOrigins, origin) {
			cfg.RelayOrigins = append(cfg.RelayOrigins, origin)
		}
	}
	return cfg
}

func validateRelayEnrollment(cfg *relayEnrollmentConfig) error {
	if cfg == nil {
		return errors.New("no relay enrollment")
	}
	if cfg.BaseURL == "" || cfg.EnrollmentToken == "" || cfg.HostID == "" {
		return errors.New("relay enrollment requires base_url, enrollment_token, and host_id")
	}
	base, err := normalizeRelayBase(cfg.BaseURL)
	if err != nil {
		return err
	}
	cfg.BaseURL = base
	if len(cfg.RelayOrigins) == 0 {
		cfg.RelayOrigins = []string{base}
	}
	for i, origin := range cfg.RelayOrigins {
		normalized, err := normalizeRelayBase(origin)
		if err != nil {
			return fmt.Errorf("relay origin %q: %w", origin, err)
		}
		cfg.RelayOrigins[i] = normalized
	}
	// relay_origins are additional trusted origins, not a replacement for the
	// enrolled relay itself. Preserve the enrolled origin even when operators
	// configure backups or migration endpoints.
	if !stringSliceContains(cfg.RelayOrigins, base) {
		cfg.RelayOrigins = append([]string{base}, cfg.RelayOrigins...)
	}
	for _, endpoint := range cfg.EndpointHints {
		if endpoint.URL == "" || endpoint.Transport == "" {
			return errors.New("relay endpoint hints require transport and url")
		}
		if !endpointTransportSupported(endpoint.Transport) {
			return fmt.Errorf("endpoint hint %q has unsupported transport %q", endpoint.URL, endpoint.Transport)
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || u.Host == "" {
			return fmt.Errorf("endpoint hint %q is not an absolute URL", endpoint.URL)
		}
		wantScheme := map[string]string{"wt": "https", "ws": "ws", "wss": "wss"}[endpoint.Transport]
		if u.Scheme != wantScheme {
			return fmt.Errorf("endpoint hint %q has scheme %q, want %q", endpoint.URL, u.Scheme, wantScheme)
		}
		if endpoint.Scope != "public" && endpoint.Scope != "lan" {
			return fmt.Errorf("endpoint hint %q has invalid scope %q", endpoint.URL, endpoint.Scope)
		}
	}
	return nil
}

func relayURLFor(base, path string, websocketScheme bool) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	if websocketScheme {
		if u.Scheme == "https" {
			u.Scheme = "wss"
		} else {
			u.Scheme = "ws"
		}
	}
	u.Path = path
	u.RawQuery = ""
	return u.String(), nil
}

func relayURLOwned(cfg *relayEnrollmentConfig, raw string) bool {
	if cfg == nil || raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := u.Scheme
	if scheme == "wss" {
		scheme = "https"
	} else if scheme == "ws" {
		scheme = "http"
	}
	for _, origin := range cfg.RelayOrigins {
		ou, err := url.Parse(origin)
		if err != nil {
			continue
		}
		if scheme == ou.Scheme && strings.EqualFold(u.Host, ou.Host) {
			return true
		}
	}
	return false
}
