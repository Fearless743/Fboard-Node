package faketcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fearless743/fboard-node/internal/xraycore/common"
	xerrors "github.com/fearless743/fboard-node/internal/xraycore/common/errors"
	xnet "github.com/fearless743/fboard-node/internal/xraycore/common/net"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet"
	kcpcfg "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"gopkg.in/yaml.v3"
)

const protocolName = "faketcp"

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(protocolName, func() interface{} {
		return new(Config)
	}))
}

// parseSettings decodes the raw JSON settings stored in the transport proto
// config into kcp-over-tcp's native Config. JSON is a subset of YAML, so the
// yaml.v3 decoder (which understands duration strings and the custom
// stripe_conns scalar) is reused directly.
func parseSettings(protoCfg *Config) (*kcpcfg.Config, error) {
	if protoCfg == nil {
		return nil, xerrors.New("faketcp: missing transport settings")
	}
	raw := strings.TrimSpace(protoCfg.GetSettingsJson())
	if raw == "" {
		raw = "{}"
	}
	cfg := &kcpcfg.Config{SkipInboundCheck: true}
	if err := yaml.Unmarshal([]byte(raw), cfg); err != nil {
		return nil, xerrors.New("faketcp: invalid settings").Base(err)
	}
	cfg.SkipInboundCheck = true
	return cfg, nil
}

// addressToNetip converts an xray listen address into a netip.Addr.
// Nil or wildcard addresses map to IPv6 unspecified (dual-stack).
func addressToNetip(address xnet.Address) (netip.Addr, error) {
	if address == nil {
		return netip.IPv6Unspecified(), nil
	}
	if address.Family().IsDomain() {
		return netip.Addr{}, fmt.Errorf("domain listen address %q is not supported", address.Domain())
	}
	ip := address.IP()
	if ip == nil {
		return netip.IPv6Unspecified(), nil
	}
	if v4 := ip.To4(); v4 != nil {
		addr, ok := netip.AddrFromSlice(v4)
		if !ok {
			return netip.Addr{}, fmt.Errorf("invalid IPv4 listen address %q", ip.String())
		}
		return addr.Unmap(), nil
	}
	addr, ok := netip.AddrFromSlice(ip.To16())
	if !ok {
		return netip.Addr{}, fmt.Errorf("invalid IPv6 listen address %q", ip.String())
	}
	return addr.Unmap(), nil
}

// joinHostPort formats an IP and port using net.JoinHostPort conventions.
func joinHostPort(ip netip.Addr, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// resolveDestIP resolves an xray destination into a concrete IP address.
func resolveDestIP(ctx context.Context, address xnet.Address) (netip.Addr, error) {
	if address == nil {
		return netip.Addr{}, fmt.Errorf("missing server address")
	}
	if !address.Family().IsDomain() {
		ip := address.IP()
		if v4 := ip.To4(); v4 != nil {
			addr, _ := netip.AddrFromSlice(v4)
			return addr.Unmap(), nil
		}
		addr, ok := netip.AddrFromSlice(ip.To16())
		if !ok {
			return netip.Addr{}, fmt.Errorf("invalid server IP %q", ip.String())
		}
		return addr.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", address.Domain())
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP resolved for %q", address.Domain())
	}
	// Prefer IPv4 when available, matching typical client behavior.
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return ips[0].Unmap(), nil
}
