package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

func deviceStorePath(dir string) string {
	return filepath.Join(dir, "devices.json")
}

func commandConfigDir(fs *flag.FlagSet) *string {
	return fs.String("config-dir", "", "agent config directory (default ~/.config/distancedesktop)")
}

func chosenConfigDir(override string) string {
	if override != "" {
		return override
	}
	return configDir()
}

// runDeviceCommand handles pairing/device management subcommands. It returns
// false when args do not name one, so normal server startup can continue.
func runDeviceCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	if cmd != "pair" && cmd != "devices" && cmd != "unpair" && cmd != "enroll" {
		return false
	}
	fs := flag.NewFlagSet("distance-agent "+cmd, flag.ExitOnError)
	dirFlag := commandConfigDir(fs)
	var enrollURL, enrollToken, enrollHostID, enrollName string
	var enrollOrigins, enrollHints stringList
	if cmd == "enroll" {
		fs.StringVar(&enrollURL, "relay-url", "", "relay base URL")
		fs.StringVar(&enrollToken, "enrollment-token", "", "relay enrollment token")
		fs.StringVar(&enrollHostID, "host-id", "", "relay-provisioned host_id")
		fs.StringVar(&enrollName, "name", "", "display name")
		fs.Var(&enrollOrigins, "relay-origin", "additional trusted relay origin (repeatable)")
		fs.Var(&enrollHints, "endpoint-hint", "direct endpoint hint transport=wt,url=https://host:52020/wt,scope=public (repeatable)")
	}
	_ = fs.Parse(args[1:])
	dir := chosenConfigDir(*dirFlag)
	if cmd == "enroll" {
		cfg := applyRelayFlagOverrides(nil, enrollURL, enrollToken, enrollHostID, enrollName, enrollOrigins)
		for _, rawHint := range enrollHints {
			parts := parseKV(rawHint)
			hint := relayEndpointHint{Transport: parts["transport"], URL: parts["url"], Scope: parts["scope"]}
			cfg.EndpointHints = append(cfg.EndpointHints, hint)
		}
		if err := validateRelayEnrollment(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
			os.Exit(2)
		}
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
			os.Exit(1)
		}
		if err := writePrivateFile(relayEnrollmentPath(dir), append(data, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "enroll: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Enrolled host %s for relay %s in %s\n", cfg.HostID, cfg.BaseURL, relayEnrollmentPath(dir))
		fmt.Println("Restart the agent to connect its relay control tunnel.")
		return true
	}
	store, err := loadOrCreateDeviceStore(deviceStorePath(dir))
	if err != nil {
		fmt.Fprintf(os.Stderr, "device store: %v\n", err)
		os.Exit(1)
	}

	switch cmd {
	case "pair":
		code, expires, err := createPairingWindow(dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pair: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Pairing code: %s\n", code)
		fmt.Printf("Expires at %s; at most %d wrong attempts are accepted.\n", expires.Format(time.RFC3339), pairingMaxAttempts)
		fmt.Println("Enter this code on the client. The window closes after one successful pairing.")
	case "devices":
		devices, err := store.listDevices()
		if err != nil {
			fmt.Fprintf(os.Stderr, "devices: %v\n", err)
			os.Exit(1)
		}
		sort.Slice(devices, func(i, j int) bool { return devices[i].DeviceID < devices[j].DeviceID })
		if len(devices) == 0 {
			fmt.Println("No paired devices.")
			return true
		}
		for _, d := range devices {
			fmt.Printf("%s  %s  paired=%s  last_seen=%s\n", d.DeviceID, d.Name, d.PairedAt, d.LastSeen)
		}
	case "unpair":
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: distance-agent unpair [--config-dir DIR] <device_id>")
			os.Exit(2)
		}
		id := fs.Arg(0)
		removed, err := store.removeDevice(id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "unpair: %v\n", err)
			os.Exit(1)
		}
		if !removed {
			fmt.Fprintf(os.Stderr, "no paired device %q\n", id)
			os.Exit(1)
		}
		fmt.Printf("Unpaired %s\n", id)
	}
	return true
}
