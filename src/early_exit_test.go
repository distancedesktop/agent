package main

import (
	"flag"
	"os"
	"os/exec"
	"testing"

	"distancedesktop/agent/src/backend"
)

func TestEarlyExits(t *testing.T) {
	if mode := os.Getenv("DISTANCE_TEST_EARLY_EXIT"); mode != "" {
		backend.Register(fakeBackend{})
		flag.CommandLine = flag.NewFlagSet("agent", flag.ExitOnError)
		os.Args = []string{"agent", "--backend", "fake", "--" + mode}
		main()
		return
	}
	for _, mode := range []string{"dry-run", "fingerprint"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestEarlyExits$")
			cmd.Env = append(os.Environ(), "DISTANCE_TEST_EARLY_EXIT="+mode, "HOME="+dir, "XDG_CONFIG_HOME="+dir)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", mode, err, out)
			}
		})
	}
}
