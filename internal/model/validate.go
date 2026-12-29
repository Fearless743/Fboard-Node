package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/fearless743/fboard-node/internal/config"
)

// maxHysteriaListenPorts caps how many UDP sockets Hy2 multi-port listen may open.
// Matches the panel-side cap in ServerService::hysteriaListenPorts.
const maxHysteriaListenPorts = 1024

// MaxCustomOutbounds caps panel-supplied custom outbounds: each entry becomes
// a live outbound (sockets, timers, goroutines) in the kernel.
const MaxCustomOutbounds = 20

// MaxCustomRoutes caps panel-supplied custom routes (raw + structured rules):
// unbounded rule lists inflate kernel memory and per-connection match cost.
const MaxCustomRoutes = 200

// ValidateNodeSpec validates the node spec against the fixed xray kernel capabilities.
func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	if err := validateHysteriaListenPorts(n); err != nil {
		return err
	}

	if err := validateMasque(n); err != nil {
		return err
	}

	if err := validateSnell(n); err != nil {
		return err
	}

	if err := validateTsubasa(n); err != nil {
		return err
	}

	if len(n.CustomOutbounds) > MaxCustomOutbounds {
		return fmt.Errorf("custom_outbounds exceeds max %d (got %d)", MaxCustomOutbounds, len(n.CustomOutbounds))
	}
	if len(n.CustomRoutes)+len(n.CustomRouteRules) > MaxCustomRoutes {
		return fmt.Errorf("custom_routes exceeds max %d (got %d)", MaxCustomRoutes, len(n.CustomRoutes)+len(n.CustomRouteRules))
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsWithTags(n.CustomOutbounds, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	return nil
}

// validateMasque checks dual-mode requirements: an ECDSA P-256 endpoint
// private key (PEM) to serve the QUIC TLS certificate that usque clients
// pin (and sing-box clients skip-verifying), plus at least one tunnel
// prefix for static-IP validation.
func validateMasque(n *NodeSpec) error {
	if !strings.EqualFold(n.Protocol, "masque") {
		return nil
	}
	if strings.TrimSpace(n.MasqueEndpointPrivateKey) == "" {
		return fmt.Errorf("masque requires endpoint private key (masque_endpoint_private_key)")
	}
	if len(n.MasqueAddresses) == 0 {
		return fmt.Errorf("masque requires at least one tunnel address (masque_addresses)")
	}
	return nil
}
func validateSnell(n *NodeSpec) error {
	if !strings.EqualFold(n.Protocol, "snell") {
		return nil
	}
	if strings.TrimSpace(n.SnellPSK) == "" {
		return fmt.Errorf("snell requires psk (snell_psk)")
	}
	if version := n.SnellVersion; version != 0 && version != 5 && version != 6 {
		return fmt.Errorf("snell inbound only supports version 5 or 6, got %d", version)
	}
	return nil
}

func validateTsubasa(n *NodeSpec) error {
	if !strings.EqualFold(n.Protocol, "tsubasa") {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(n.TsubasaMode))
	if mode == "" {
		mode = "server"
	}
	switch mode {
	case "server", "tun":
	default:
		return fmt.Errorf("tsubasa mode must be server|tun, got %q", n.TsubasaMode)
	}
	upstream := strings.TrimSpace(n.TsubasaUpstream)
	if mode == "server" && upstream == "" {
		return fmt.Errorf("tsubasa server mode requires upstream (tsubasa_upstream)")
	}
	if upstream != "" {
		if _, _, err := net.SplitHostPort(upstream); err != nil {
			return fmt.Errorf("tsubasa upstream %q must be host:port: %w", upstream, err)
		}
	}
	transport := strings.ToLower(strings.TrimSpace(n.TsubasaTransport))
	if transport == "" {
		transport = "udp"
	}
	switch transport {
	case "udp", "faketcp", "auto":
	default:
		return fmt.Errorf("tsubasa transport must be udp|faketcp|auto, got %q", n.TsubasaTransport)
	}
	if mode == "tun" && transport == "auto" {
		return fmt.Errorf("tsubasa transport=auto is only supported in server mode")
	}
	obfsPrefix := strings.ToLower(strings.TrimSpace(n.TsubasaObfsPrefix))
	switch obfsPrefix {
	case "", "none", "tls":
	default:
		return fmt.Errorf("tsubasa obfs prefix must be none|tls, got %q", n.TsubasaObfsPrefix)
	}
	look := strings.ToLower(strings.TrimSpace(n.TsubasaLook))
	switch look {
	case "", "none", "quic":
	default:
		return fmt.Errorf("tsubasa look must be none|quic, got %q", n.TsubasaLook)
	}
	if look == "quic" {
		site := strings.TrimSpace(n.TsubasaLookSite)
		if site == "" {
			return fmt.Errorf("tsubasa look=quic requires look_site (host:port)")
		}
		if _, _, err := net.SplitHostPort(site); err != nil {
			return fmt.Errorf("tsubasa look_site %q must be host:port: %w", site, err)
		}
	}
	policy := strings.ToLower(strings.TrimSpace(n.TsubasaPolicy))
	switch policy {
	case "", "auto", "padup", "pad-up", "pad", "split":
	default:
		return fmt.Errorf("tsubasa policy must be auto|padup|split, got %q", n.TsubasaPolicy)
	}
	if n.TsubasaMTU != 0 && (n.TsubasaMTU < 576 || n.TsubasaMTU > 65535) {
		return fmt.Errorf("tsubasa mtu out of range: %d", n.TsubasaMTU)
	}
	if n.TsubasaTunMTU != 0 && (n.TsubasaTunMTU < 576 || n.TsubasaTunMTU > 9000) {
		return fmt.Errorf("tsubasa tun mtu out of range: %d", n.TsubasaTunMTU)
	}
	if n.TsubasaIdleSecs < 0 || n.TsubasaIdleSecs > 86400 {
		return fmt.Errorf("tsubasa idle secs out of range: %d", n.TsubasaIdleSecs)
	}
	if n.TsubasaFECGen < 0 || n.TsubasaFECGen > 128 {
		return fmt.Errorf("tsubasa fec gen out of range: %d", n.TsubasaFECGen)
	}
	if n.TsubasaFECMin < 0 || n.TsubasaFECMin > 128 {
		return fmt.Errorf("tsubasa fec min out of range: %d", n.TsubasaFECMin)
	}
	if n.TsubasaFECGen > 0 && n.TsubasaFECMin > n.TsubasaFECGen {
		return fmt.Errorf("tsubasa fec min %d exceeds fec gen %d", n.TsubasaFECMin, n.TsubasaFECGen)
	}
	if n.TsubasaFECTarget < 0 || n.TsubasaFECTarget >= 1 {
		return fmt.Errorf("tsubasa fec target out of range [0,1): %v", n.TsubasaFECTarget)
	}
	if n.TsubasaWorkers < 0 || n.TsubasaWorkers > 64 {
		return fmt.Errorf("tsubasa workers out of range: %d", n.TsubasaWorkers)
	}
	if mode == "tun" {
		tunAddr := strings.TrimSpace(n.TsubasaTunAddr)
		if tunAddr == "" {
			return fmt.Errorf("tsubasa tun mode requires tun_addr (tsubasa_tun_addr)")
		}
		ip, _, err := net.ParseCIDR(tunAddr)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("tsubasa tun_addr %q must be an IPv4 CIDR", n.TsubasaTunAddr)
		}
		if len(n.TsubasaTunName) > 15 {
			return fmt.Errorf("tsubasa tun_name %q exceeds 15 chars", n.TsubasaTunName)
		}
	}
	return nil
}

func validateHysteriaListenPorts(n *NodeSpec) error {
	raw := strings.TrimSpace(n.ListenPorts)
	if raw == "" {
		return nil
	}
	if !strings.EqualFold(n.Protocol, "hysteria") {
		// Ignore on non-Hy2; panel only sets this for hysteria.
		return nil
	}
	// Realms uses punched path; multi-port listen is unused (warn via empty apply).
	if strings.TrimSpace(n.Realm) != "" {
		return nil
	}

	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return fmt.Errorf("listen_ports must be a range like \"10000-20000\", got %q", raw)
	}
	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || start < 1 || start > 65535 || end < 1 || end > 65535 || end < start {
		return fmt.Errorf("listen_ports is invalid: %q", raw)
	}
	span := end - start + 1
	if span > maxHysteriaListenPorts {
		return fmt.Errorf("listen_ports span %d exceeds max %d", span, maxHysteriaListenPorts)
	}
	return nil
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
