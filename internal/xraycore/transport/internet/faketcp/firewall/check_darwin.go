//go:build darwin

package firewall

import "os"

// CheckPlatformPreflight returns macOS startup warnings. macOS support is a DEMO
// build that has not been validated on real Apple hardware yet.
func CheckPlatformPreflight() []string {
	warns := []string{
		"WARNING: macOS (darwin) support is a DEMO build and has not been validated on real Mac hardware; client mode only.",
	}
	if os.Geteuid() != 0 {
		warns = append(warns, "WARNING: raw /dev/bpf capture/injection and pf rules require root; run with sudo.")
	}
	return warns
}
