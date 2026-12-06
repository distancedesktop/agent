package main

import (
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
	if cmd != "pair" && cmd != "devices" && cmd != "unpair" {
		return false
	}
	fs := flag.NewFlagSet("distance-agent "+cmd, flag.ExitOnError)
	dirFlag := commandConfigDir(fs)
	_ = fs.Parse(args[1:])
	dir := chosenConfigDir(*dirFlag)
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
