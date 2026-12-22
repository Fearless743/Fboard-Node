//go:build windows

package firewall

import (
	"os/exec"
	"strings"
)

// CheckPlatformPreflight checks whether Windows Defender Firewall is active.
// If any profile is OFF, tcpip.sys may observe incoming Fake-TCP segments and emit RST.
func CheckPlatformPreflight() []string {
	out, err := exec.Command("netsh", "advfirewall", "show", "allprofiles", "state").CombinedOutput()
	if err != nil {
		return []string{"WARNING: unable to query Windows Defender Firewall state via netsh; ensure Windows Firewall is enabled to suppress kernel RST packets."}
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "State") && strings.EqualFold(fields[1], "OFF") {
			return []string{"WARNING: Windows Defender Firewall has one or more profiles turned OFF. Kernel tcpip.sys may emit RST packets and break Fake-TCP connections."}
		}
	}
	return nil
}
