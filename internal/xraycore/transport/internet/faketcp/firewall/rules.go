package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

func parseFirewallIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return ip.Unmap(), nil
}

const (
	winRuleInName  = "kcp-over-tcp-in"
	winRuleOutName = "kcp-over-tcp-out"
	nftTableName   = "kcp_over_tcp"
	// pfAnchor lives under the stock macOS `anchor "com.apple/*"` hook in
	// /etc/pf.conf, so loading it never touches the user's main ruleset.
	pfAnchor = "com.apple/kcp-over-tcp"
)

// nftTableNameFor returns a per-port nftables table name so multiple
// listeners/dialers on the same host do not clobber each other's rules.
func nftTableNameFor(port uint16) string {
	return fmt.Sprintf("%s_%d", nftTableName, port)
}

// DefaultBackend returns the default deterministic firewall backend for an OS.
func DefaultBackend(osName string) string {
	switch strings.ToLower(osName) {
	case "windows":
		return "netsh"
	case "darwin":
		return "pf"
	default:
		return "iptables"
	}
}

func lookPathWithSbin(bin string) (string, error) {
	if p, err := exec.LookPath(bin); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin"} {
		if p, err := exec.LookPath(dir + "/" + bin); err == nil {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

func detectLinuxCandidates(lookPath func(string) (string, error)) ([]string, error) {
	var out []string
	if _, err := lookPath("nft"); err == nil {
		out = append(out, "nftables")
	}
	if _, err := lookPath("iptables"); err == nil {
		out = append(out, "iptables")
	} else if _, err := lookPath("ip6tables"); err == nil {
		out = append(out, "iptables")
	}
	if len(out) == 0 {
		return nil, errors.New("neither nftables (nft) nor iptables/ip6tables found")
	}
	return out, nil
}

// DetectBackend detects the preferred firewall backend available on the host OS.
// On Linux it prefers nftables when `nft` is installed, falling back to iptables.
func DetectBackend(osName string) (string, error) {
	switch strings.ToLower(osName) {
	case "windows":
		return "netsh", nil
	case "darwin":
		return "pf", nil
	case "linux":
		cands, err := detectLinuxCandidates(lookPathWithSbin)
		if err != nil {
			return "", err
		}
		return cands[0], nil
	default:
		return "", fmt.Errorf("unsupported os %q", osName)
	}
}

func resolveBackend(osName, backend string) (string, error) {
	b := strings.ToLower(backend)
	if b == "" {
		return DefaultBackend(osName), nil
	}
	if b == "auto" {
		return DetectBackend(osName)
	}
	return b, nil
}

func iptablesIdempotentCmd(cmdStr string) string {
	if (strings.HasPrefix(cmdStr, "iptables ") || strings.HasPrefix(cmdStr, "ip6tables ")) && strings.Contains(cmdStr, " -I ") {
		checkCmd := strings.Replace(cmdStr, " -I ", " -C ", 1)
		return checkCmd + " >/dev/null 2>&1 || " + cmdStr
	}
	return cmdStr
}

// renderPFRules returns commands that (re)load the kcp-over-tcp pf anchor with
// RST-suppression rules for all targets and make sure pf is enabled.
// BPF taps frames before pf, and BPF-injected frames bypass pf, so blocking the
// flow at pf only hides it from the macOS TCP stack (no kernel RSTs).
func renderPFRules(targets []Target) []string {
	var lines []string
	for _, t := range targets {
		ip, err := parseFirewallIP(t.IP)
		if err == nil && ip.Is6() {
			lines = append(lines,
				fmt.Sprintf("'block drop in quick inet6 proto tcp from %s port %d to any'", ip.String(), t.Port),
				fmt.Sprintf("'block drop out quick inet6 proto tcp from any to %s port %d'", ip.String(), t.Port),
			)
		} else {
			lines = append(lines,
				fmt.Sprintf("'block drop in quick proto tcp from %s port %d to any'", t.IP, t.Port),
				fmt.Sprintf("'block drop out quick proto tcp from any to %s port %d'", t.IP, t.Port),
			)
		}
	}
	return []string{
		fmt.Sprintf("printf '%%s\\n' %s | pfctl -a %s -f -", strings.Join(lines, " "), pfAnchor),
		`pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -f /etc/pf.conf`,
		`pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || pfctl -e`,
	}
}

func pfCleanupRules() []string {
	return []string{fmt.Sprintf("pfctl -a %s -F all", pfAnchor)}
}

// RenderRules returns shell commands to install RST-suppression firewall rules.
func RenderRules(osName, mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	if mode != "client" && mode != "server" {
		return nil, fmt.Errorf("unsupported mode %q", mode)
	}
	if serverPort == 0 {
		return nil, errors.New("serverPort must be > 0")
	}
	if mode == "client" {
		ip, err := parseFirewallIP(serverIP)
		if err != nil {
			return nil, fmt.Errorf("client mode requires valid IPv4 or IPv6 serverIP, got %q", serverIP)
		}
		serverIP = ip.String()
	} else if serverIP != "" {
		ip, err := parseFirewallIP(serverIP)
		if err != nil {
			return nil, fmt.Errorf("server mode invalid listen IP %q: %w", serverIP, err)
		}
		serverIP = ip.String()
	}

	osName = strings.ToLower(osName)
	resolvedBackend, err := resolveBackend(osName, backend)
	if err != nil {
		return nil, err
	}
	backend = resolvedBackend

	switch osName {
	case "linux":
		return renderLinuxRules(mode, serverIP, serverPort, backend)
	case "windows":
		if mode != "client" {
			return nil, errors.New("windows firewall rules are only supported for client mode")
		}
		if backend != "netsh" {
			return nil, fmt.Errorf("unsupported windows backend %q (expected netsh)", backend)
		}
		return []string{
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=in action=block protocol=TCP remoteip=%s remoteport=%d`, winRuleInName, serverIP, serverPort),
			fmt.Sprintf(`netsh advfirewall firewall add rule name="%s" dir=out action=block protocol=TCP remoteip=%s remoteport=%d`, winRuleOutName, serverIP, serverPort),
		}, nil
	case "darwin":
		if mode != "client" {
			return nil, errors.New("macOS (darwin) firewall rules are only supported for client mode")
		}
		if backend != "pf" {
			return nil, fmt.Errorf("unsupported darwin backend %q (expected pf)", backend)
		}
		return renderPFRules([]Target{{IP: serverIP, Port: serverPort}}), nil
	default:
		return nil, fmt.Errorf("unsupported os %q", osName)
	}
}

func renderLinuxRules(mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	isV6 := false
	isDualStackServer := false
	if serverIP != "" {
		if ip, err := parseFirewallIP(serverIP); err == nil {
			isV6 = ip.Is6()
			isDualStackServer = mode == "server" && ip.Is6() && ip.IsUnspecified()
			serverIP = ip.String()
		}
	}
	switch backend {
	case "iptables":
		if mode == "server" {
			if isDualStackServer {
				return []string{
					fmt.Sprintf("iptables -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", serverPort),
					fmt.Sprintf("iptables -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", serverPort),
					fmt.Sprintf("iptables -I INPUT -p tcp --dport %d -j DROP", serverPort),
					fmt.Sprintf("iptables -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", serverPort),
					fmt.Sprintf("ip6tables -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", serverPort),
					fmt.Sprintf("ip6tables -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", serverPort),
					fmt.Sprintf("ip6tables -I INPUT -p tcp --dport %d -j DROP", serverPort),
					fmt.Sprintf("ip6tables -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", serverPort),
				}, nil
			}
			bin := "iptables"
			if isV6 {
				bin = "ip6tables"
			}
			return []string{
				fmt.Sprintf("%s -t raw -I PREROUTING -p tcp --dport %d -j CT --notrack", bin, serverPort),
				fmt.Sprintf("%s -t raw -I OUTPUT -p tcp --sport %d -j CT --notrack", bin, serverPort),
				fmt.Sprintf("%s -I INPUT -p tcp --dport %d -j DROP", bin, serverPort),
				fmt.Sprintf("%s -I OUTPUT -p tcp --sport %d --tcp-flags RST RST -j DROP", bin, serverPort),
			}, nil
		}
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		return []string{
			fmt.Sprintf("%s -t raw -I PREROUTING -s %s -p tcp --sport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -t raw -I OUTPUT -d %s -p tcp --dport %d -j CT --notrack", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I INPUT -s %s -p tcp --sport %d -j DROP", bin, serverIP, serverPort),
			fmt.Sprintf("%s -I OUTPUT -d %s -p tcp --dport %d --tcp-flags RST RST -j DROP", bin, serverIP, serverPort),
		}, nil

	case "nftables":
		if mode == "server" {
			return []string{
				fmt.Sprintf("nft add table inet %s", nftTableNameFor(serverPort)),
				fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableNameFor(serverPort)),
				fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableNameFor(serverPort)),
				fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableNameFor(serverPort)),
				fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableNameFor(serverPort)),
				fmt.Sprintf("nft add rule inet %s raw_prerouting tcp dport %d notrack", nftTableNameFor(serverPort), serverPort),
				fmt.Sprintf("nft add rule inet %s raw_output tcp sport %d notrack", nftTableNameFor(serverPort), serverPort),
				fmt.Sprintf("nft add rule inet %s filter_input tcp dport %d drop", nftTableNameFor(serverPort), serverPort),
				fmt.Sprintf("nft add rule inet %s filter_output tcp sport %d tcp flags '&' rst == rst drop", nftTableNameFor(serverPort), serverPort),
			}, nil
		}
		ipFam := "ip"
		if isV6 {
			ipFam = "ip6"
		}
		return []string{
			fmt.Sprintf("nft add table inet %s", nftTableNameFor(serverPort)),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableNameFor(serverPort)),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableNameFor(serverPort)),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableNameFor(serverPort)),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableNameFor(serverPort)),
			fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %d notrack", nftTableNameFor(serverPort), ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %d notrack", nftTableNameFor(serverPort), ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %d drop", nftTableNameFor(serverPort), ipFam, serverIP, serverPort),
			fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableNameFor(serverPort), ipFam, serverIP, serverPort),
		}, nil

	default:
		return nil, fmt.Errorf("unsupported linux backend %q (expected iptables or nftables)", backend)
	}
}

// RenderCleanupRules returns shell commands to remove previously installed rules.
func RenderCleanupRules(osName, mode, serverIP string, serverPort uint16, backend string) ([]string, error) {
	osName = strings.ToLower(osName)
	resolvedBackend, err := resolveBackend(osName, backend)
	if err != nil {
		return nil, err
	}
	backend = resolvedBackend

	rules, err := RenderRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}

	switch backend {
	case "iptables":
		out := make([]string, len(rules))
		for i, r := range rules {
			out[i] = strings.Replace(r, " -I ", " -D ", 1)
		}
		return out, nil
	case "nftables":
		return []string{
			fmt.Sprintf("nft delete table inet %s", nftTableNameFor(serverPort)),
		}, nil
	case "pf":
		return pfCleanupRules(), nil
	case "netsh":
		return []string{
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, winRuleInName),
			fmt.Sprintf(`netsh advfirewall firewall delete rule name="%s"`, winRuleOutName),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported backend %q", backend)
	}
}

type Manager struct {
	osName       string
	backend      string
	bestEffortV4 bool // dual-stack iptables: tolerate IPv4-only or IPv6-only hosts
	applyRules   []string
	cleanupRules []string
	appliedClean []string
	execFn       func(cmd string) error
	fallback     *Manager
}

// Backend returns the active firewall backend name (updated if auto-fallback occurs during Apply).
func (m *Manager) Backend() string {
	return m.backend
}

func newAutoManager(osName, mode, serverIP string, serverPort uint16, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewManager(osNameLower, mode, serverIP, serverPort, b, execFn)
	}
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := NewManager(osNameLower, mode, serverIP, serverPort, cands[0], execFn)
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := NewManager(osNameLower, mode, serverIP, serverPort, cands[1], execFn); err == nil {
			primary.fallback = fb
		}
	}
	return primary, nil
}

func NewManager(osName, mode, serverIP string, serverPort uint16, backend string, execFn func(cmd string) error) (*Manager, error) {
	if strings.EqualFold(backend, "auto") {
		return newAutoManager(osName, mode, serverIP, serverPort, execFn, lookPathWithSbin)
	}
	applyRules, err := RenderRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	cleanupRules, err := RenderCleanupRules(osName, mode, serverIP, serverPort, backend)
	if err != nil {
		return nil, err
	}
	if backend == "" {
		backend = DefaultBackend(osName)
	}
	if execFn == nil {
		execFn = defaultExec(osName)
	}
	bestEffort := false
	if strings.ToLower(backend) == "iptables" && mode == "server" && serverIP != "" {
		if ip, err := parseFirewallIP(serverIP); err == nil && ip.Is6() && ip.IsUnspecified() {
			bestEffort = true
		}
	}
	return &Manager{
		osName:       strings.ToLower(osName),
		backend:      strings.ToLower(backend),
		bestEffortV4: bestEffort,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

type Target struct {
	IP   string
	Port uint16
}

// RenderMultiClientRules returns shell commands to install RST-suppression rules
// covering one or more client endpoints without clobbering shared tables/anchors.
func RenderMultiClientRules(osName string, targets []Target, backend string) ([]string, error) {
	mgr, err := NewMultiClientManager(osName, targets, backend, nil)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), mgr.applyRules...), nil
}

func newAutoMultiClientManager(osName string, targets []Target, execFn func(cmd string) error, lookPath func(string) (string, error)) (*Manager, error) {
	osNameLower := strings.ToLower(osName)
	if osNameLower != "linux" {
		b, err := DetectBackend(osNameLower)
		if err != nil {
			return nil, err
		}
		return NewMultiClientManager(osNameLower, targets, b, execFn)
	}
	cands, err := detectLinuxCandidates(lookPath)
	if err != nil {
		return nil, err
	}
	primary, err := NewMultiClientManager(osNameLower, targets, cands[0], execFn)
	if err != nil {
		return nil, err
	}
	if len(cands) > 1 {
		if fb, err := NewMultiClientManager(osNameLower, targets, cands[1], execFn); err == nil {
			primary.fallback = fb
		}
	}
	return primary, nil
}

// NewMultiClientManager creates a firewall Manager covering one or more client server endpoints
// without clobbering shared nftables tables across endpoints.
func NewMultiClientManager(osName string, targets []Target, backend string, execFn func(cmd string) error) (*Manager, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if strings.EqualFold(backend, "auto") {
		return newAutoMultiClientManager(osName, targets, execFn, lookPathWithSbin)
	}
	if len(targets) == 1 {
		return NewManager(osName, "client", targets[0].IP, targets[0].Port, backend, execFn)
	}

	osNameLower := strings.ToLower(osName)
	backendLower := strings.ToLower(backend)
	if backendLower == "" {
		backendLower = DefaultBackend(osNameLower)
	}
	if execFn == nil {
		execFn = defaultExec(osNameLower)
	}

	var applyRules, cleanupRules []string
	switch backendLower {
	case "pf":
		if osNameLower != "darwin" {
			return nil, fmt.Errorf("pf backend is only supported on darwin, got %q", osNameLower)
		}
		for _, t := range targets {
			if _, err := parseFirewallIP(t.IP); err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid pf target %s:%d", t.IP, t.Port)
			}
		}
		// A single anchor load must carry every endpoint (each -f replaces the anchor).
		applyRules = renderPFRules(targets)
		cleanupRules = pfCleanupRules()
	case "nftables":
		applyRules = append(applyRules,
			fmt.Sprintf("nft add table inet %s", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_prerouting '{ type filter hook prerouting priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s raw_output '{ type filter hook output priority raw; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_input '{ type filter hook input priority filter; policy accept; }'", nftTableName),
			fmt.Sprintf("nft add chain inet %s filter_output '{ type filter hook output priority filter; policy accept; }'", nftTableName),
		)
		for _, t := range targets {
			ip, err := parseFirewallIP(t.IP)
			if err != nil || t.Port == 0 {
				return nil, fmt.Errorf("invalid nftables target %s:%d", t.IP, t.Port)
			}
			ipFam := "ip"
			if ip.Is6() {
				ipFam = "ip6"
			}
			applyRules = append(applyRules,
				fmt.Sprintf("nft add rule inet %s raw_prerouting %s saddr %s tcp sport %d notrack", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s raw_output %s daddr %s tcp dport %d notrack", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s filter_input %s saddr %s tcp sport %d drop", nftTableName, ipFam, ip.String(), t.Port),
				fmt.Sprintf("nft add rule inet %s filter_output %s daddr %s tcp dport %d tcp flags '&' rst == rst drop", nftTableName, ipFam, ip.String(), t.Port),
			)
		}
		cleanupRules = []string{fmt.Sprintf("nft delete table inet %s", nftTableName)}
	default:
		for i, t := range targets {
			r, err := RenderRules(osNameLower, "client", t.IP, t.Port, backendLower)
			if err != nil {
				return nil, err
			}
			c, err := RenderCleanupRules(osNameLower, "client", t.IP, t.Port, backendLower)
			if err != nil {
				return nil, err
			}
			if backendLower == "netsh" {
				suffix := fmt.Sprintf("-%d", i+1)
				for j := range r {
					r[j] = strings.Replace(r[j], winRuleInName, winRuleInName+suffix, 1)
					r[j] = strings.Replace(r[j], winRuleOutName, winRuleOutName+suffix, 1)
				}
				for j := range c {
					c[j] = strings.Replace(c[j], winRuleInName, winRuleInName+suffix, 1)
					c[j] = strings.Replace(c[j], winRuleOutName, winRuleOutName+suffix, 1)
				}
			}
			applyRules = append(applyRules, r...)
			cleanupRules = append(cleanupRules, c...)
		}
	}

	return &Manager{
		osName:       osNameLower,
		backend:      backendLower,
		applyRules:   applyRules,
		cleanupRules: cleanupRules,
		execFn:       execFn,
	}, nil
}

func (m *Manager) applyOnce() error {
	// Dual-stack iptables server mode: apply IPv4 (iptables) and IPv6 (ip6tables)
	// rule groups independently so IPv4-only hosts (without ip6tables/IPv6) and
	// IPv6-only hosts (without iptables) both succeed cleanly.
	if m.bestEffortV4 && len(m.applyRules) == 8 && len(m.cleanupRules) == 8 {
		var v4Err, v6Err error
		v4Applied := make([]string, 0, 4)
		for i := 0; i < 4; i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v4Err = err
				for _, c := range v4Applied {
					_ = m.execFn(c)
				}
				v4Applied = nil
				break
			}
			v4Applied = append(v4Applied, m.cleanupRules[i])
		}
		v6Applied := make([]string, 0, 4)
		for i := 4; i < 8; i++ {
			if err := m.execFn(m.applyRules[i]); err != nil {
				v6Err = err
				for _, c := range v6Applied {
					_ = m.execFn(c)
				}
				v6Applied = nil
				break
			}
			v6Applied = append(v6Applied, m.cleanupRules[i])
		}
		m.appliedClean = append(v4Applied, v6Applied...)
		if v4Err != nil && v6Err != nil {
			return fmt.Errorf("apply dual-stack firewall failed (iptables: %v; ip6tables: %v)", v4Err, v6Err)
		}
		return nil
	}

	// Pre-clean stale rules on Windows/nftables for idempotency.
	if m.backend == "netsh" || m.backend == "nftables" {
		for _, cmd := range m.cleanupRules {
			_ = m.execFn(cmd)
		}
	}
	for _, cmd := range m.applyRules {
		if err := m.execFn(cmd); err != nil {
			return fmt.Errorf("apply firewall rule %q: %w", cmd, err)
		}
	}
	return nil
}

func (m *Manager) Apply() error {
	err := m.applyOnce()
	if err == nil {
		return nil
	}
	if m.fallback == nil {
		return err
	}
	primaryBackend := m.backend
	if primaryBackend == "nftables" {
		_ = m.Cleanup()
	}
	fb := m.fallback
	fbErr := fb.applyOnce()
	if fbErr != nil {
		return fmt.Errorf("apply firewall failed (%s: %v; %s: %v)", primaryBackend, err, fb.backend, fbErr)
	}
	m.backend = fb.backend
	m.bestEffortV4 = fb.bestEffortV4
	m.applyRules = fb.applyRules
	m.cleanupRules = fb.cleanupRules
	m.appliedClean = fb.appliedClean
	m.fallback = nil
	return nil
}

func (m *Manager) Cleanup() error {
	rules := m.cleanupRules
	if m.bestEffortV4 && len(m.appliedClean) > 0 {
		rules = m.appliedClean
	}
	var errs []string
	for _, cmd := range rules {
		if err := m.execFn(cmd); err != nil {
			errs = append(errs, fmt.Sprintf("%s (%v)", cmd, err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup firewall rules failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func defaultExec(osName string) func(string) error {
	return func(cmdStr string) error {
		var c *exec.Cmd
		if strings.EqualFold(osName, "windows") {
			c = exec.Command("cmd", "/C", cmdStr)
		} else {
			wrapped := iptablesIdempotentCmd(cmdStr)
			c = exec.Command("sh", "-c", `export PATH="/usr/sbin:/sbin:$PATH"; `+wrapped)
		}
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}
