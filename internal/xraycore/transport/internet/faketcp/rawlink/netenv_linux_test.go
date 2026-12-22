//go:build linux

package rawlink

import (
	"net/netip"
	"testing"
)

func TestDiscoverNetEnvLinuxIPv6Live(t *testing.T) {
	probe := netip.MustParseAddr("2001:4860:4860::8888")
	iface, gw, err := lookupRouteLinuxV6(probe)
	if err != nil {
		t.Skipf("no IPv6 default route on test host: %v", err)
	}
	env, err := DiscoverNetEnv(probe, "", "", "")
	if err != nil {
		t.Fatalf("DiscoverNetEnv(IPv6) failed (route iface=%s gw=%s): %v", iface, gw, err)
	}
	if env.InterfaceName == "" || !env.LocalIP.Is6() || env.LocalIP.IsUnspecified() {
		t.Fatalf("unexpected IPv6 NetEnv: %+v", env)
	}
	if env.GatewayMAC == ([6]byte{}) {
		t.Fatalf("expected non-zero IPv6 NDP GatewayMAC for %s on %s", env.GatewayIP, env.InterfaceName)
	}
}
