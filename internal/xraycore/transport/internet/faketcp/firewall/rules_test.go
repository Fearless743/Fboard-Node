package firewall

import (
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestRenderRulesLinuxServerAndClient(t *testing.T) {
	srvRules, err := RenderRules("linux", "server", "", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server iptables: %v", err)
	}
	if len(srvRules) != 4 {
		t.Fatalf("got %d rules, want 4: %v", len(srvRules), srvRules)
	}
	expectedSubstrings := []string{
		"-t raw -I PREROUTING -p tcp --dport 443 -j CT --notrack",
		"-t raw -I OUTPUT -p tcp --sport 443 -j CT --notrack",
		"-I INPUT -p tcp --dport 443 -j DROP",
		"-I OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP",
	}
	for i, want := range expectedSubstrings {
		if !strings.Contains(srvRules[i], want) {
			t.Errorf("rule[%d] = %q, want substring %q", i, srvRules[i], want)
		}
	}

	cliRules, err := RenderRules("linux", "client", "203.0.113.10", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux client iptables: %v", err)
	}
	if len(cliRules) != 4 {
		t.Fatalf("got %d client rules, want 4", len(cliRules))
	}
	if !strings.Contains(cliRules[0], "-s 203.0.113.10 -p tcp --sport 443") ||
		!strings.Contains(cliRules[3], "-d 203.0.113.10 -p tcp --dport 443 --tcp-flags RST RST -j DROP") {
		t.Errorf("unexpected client iptables rules: %v", cliRules)
	}

	nftRules, err := RenderRules("linux", "server", "", 443, "nftables")
	if err != nil {
		t.Fatalf("RenderRules linux server nftables: %v", err)
	}
	joined := strings.Join(nftRules, "\n")
	if !strings.Contains(joined, "notrack") || !strings.Contains(joined, "drop") || !strings.Contains(joined, "tcp dport 443") {
		t.Errorf("unexpected nftables rules:\n%s", joined)
	}
}

func TestRenderRulesWindowsClient(t *testing.T) {
	rules, err := RenderRules("windows", "client", "203.0.113.10", 443, "netsh")
	if err != nil {
		t.Fatalf("RenderRules windows client netsh: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2", len(rules))
	}
	wantIn := `netsh advfirewall firewall add rule name="kcp-over-tcp-in" dir=in action=block protocol=TCP remoteip=203.0.113.10 remoteport=443`
	wantOut := `netsh advfirewall firewall add rule name="kcp-over-tcp-out" dir=out action=block protocol=TCP remoteip=203.0.113.10 remoteport=443`
	if rules[0] != wantIn {
		t.Errorf("rules[0] = %q, want %q", rules[0], wantIn)
	}
	if rules[1] != wantOut {
		t.Errorf("rules[1] = %q, want %q", rules[1], wantOut)
	}
}

func TestManagerApplyAndCleanup(t *testing.T) {
	var executed []string
	mgr, err := NewManager("linux", "client", "203.0.113.10", 443, "iptables", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Apply executed %d commands, want 4", len(executed))
	}
	executed = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Cleanup executed %d commands, want 4", len(executed))
	}
	for _, cmd := range executed {
		if !strings.Contains(cmd, " -D ") {
			t.Errorf("expected delete command (-D), got %q", cmd)
		}
	}

	// Windows netsh manager cleans stale rules before adding
	executed = nil
	winMgr, err := NewManager("windows", "client", "203.0.113.10", 443, "netsh", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewManager windows failed: %v", err)
	}
	if err := winMgr.Apply(); err != nil {
		t.Fatalf("Windows Apply failed: %v", err)
	}
	if len(executed) != 4 {
		t.Fatalf("Windows Apply should pre-clean 2 + add 2 = 4 cmds, got %d: %v", len(executed), executed)
	}
}

func TestRenderRulesAndMultiClientDarwinPF(t *testing.T) {
	if got := DefaultBackend("darwin"); got != "pf" {
		t.Fatalf("DefaultBackend(darwin) = %q, want pf", got)
	}
	if _, err := RenderRules("darwin", "server", "", 40443, ""); err == nil {
		t.Fatal("expected error for darwin server mode, got nil")
	}

	rules, err := RenderRules("darwin", "client", "203.0.113.10", 40443, "")
	if err != nil {
		t.Fatalf("RenderRules darwin client: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "pfctl -a com.apple/kcp-over-tcp -f -") ||
		!strings.Contains(joined, "from 203.0.113.10 port 40443 to any") ||
		!strings.Contains(joined, "from any to 203.0.113.10 port 40443") {
		t.Fatalf("unexpected darwin pf rules:\n%s", joined)
	}

	multi, err := RenderMultiClientRules("darwin", []Target{
		{IP: "203.0.113.10", Port: 40443},
		{IP: "203.0.113.20", Port: 443},
	}, "")
	if err != nil {
		t.Fatalf("RenderMultiClientRules darwin: %v", err)
	}
	if len(multi) != 3 {
		t.Fatalf("got %d pf commands, want 3: %v", len(multi), multi)
	}
	if !strings.Contains(multi[0], "203.0.113.10 port 40443") || !strings.Contains(multi[0], "203.0.113.20 port 443") {
		t.Fatalf("multi-client pf command missing targets: %q", multi[0])
	}

	var executed []string
	mgr, err := NewMultiClientManager("darwin", []Target{
		{IP: "203.0.113.10", Port: 40443},
		{IP: "203.0.113.20", Port: 443},
	}, "pf", func(cmd string) error {
		executed = append(executed, cmd)
		return nil
	})
	if err != nil {
		t.Fatalf("NewMultiClientManager darwin: %v", err)
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if len(executed) != 3 {
		t.Fatalf("Apply executed %d cmds, want 3", len(executed))
	}
	executed = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if len(executed) != 1 || executed[0] != "pfctl -a com.apple/kcp-over-tcp -F all" {
		t.Fatalf("unexpected pf cleanup: %v", executed)
	}
}

func TestRenderRulesIPv6AllBackends(t *testing.T) {
	// Linux dual-stack server [::] emits both iptables + ip6tables (8 rules)
	srvDual, err := RenderRules("linux", "server", "::", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server dual-stack: %v", err)
	}
	if len(srvDual) != 8 || !strings.HasPrefix(srvDual[0], "iptables -t raw -I PREROUTING") || !strings.HasPrefix(srvDual[4], "ip6tables -t raw -I PREROUTING") {
		t.Fatalf("unexpected dual-stack iptables/ip6tables server rules: %v", srvDual)
	}

	// Specific IPv6 server emits 4 ip6tables rules only
	srv6, err := RenderRules("linux", "server", "2001:db8::1", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux server v6: %v", err)
	}
	if len(srv6) != 4 || !strings.HasPrefix(srv6[0], "ip6tables -t raw -I PREROUTING") {
		t.Fatalf("unexpected ip6tables server rules: %v", srv6)
	}
	cli6, err := RenderRules("linux", "client", "2001:db8::10", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules linux client v6: %v", err)
	}
	if len(cli6) != 4 || !strings.Contains(cli6[0], "ip6tables -t raw -I PREROUTING -s 2001:db8::10 -p tcp --sport 443") {
		t.Fatalf("unexpected ip6tables client rules: %v", cli6)
	}

	// Linux nftables mixed IPv4 + IPv6 multi-client
	nftMulti, err := RenderMultiClientRules("linux", []Target{
		{IP: "203.0.113.10", Port: 443},
		{IP: "2001:db8::10", Port: 40443},
	}, "nftables")
	if err != nil {
		t.Fatalf("RenderMultiClientRules nftables mixed: %v", err)
	}
	joined := strings.Join(nftMulti, "\n")
	if !strings.Contains(joined, "ip saddr 203.0.113.10 tcp sport 443") ||
		!strings.Contains(joined, "ip6 saddr 2001:db8::10 tcp sport 40443") {
		t.Fatalf("mixed nftables rules missing v4/v6:\n%s", joined)
	}

	// macOS pf IPv6
	pf6, err := RenderRules("darwin", "client", "2001:db8::10", 40443, "pf")
	if err != nil {
		t.Fatalf("RenderRules darwin v6: %v", err)
	}
	if !strings.Contains(pf6[0], "inet6 proto tcp from 2001:db8::10 port 40443") {
		t.Fatalf("unexpected pf v6 rules: %v", pf6)
	}

	// Windows netsh IPv6
	win6, err := RenderRules("windows", "client", "2001:db8::10", 443, "netsh")
	if err != nil {
		t.Fatalf("RenderRules windows v6: %v", err)
	}
	if !strings.Contains(win6[0], "remoteip=2001:db8::10 remoteport=443") {
		t.Fatalf("unexpected windows netsh v6 rules: %v", win6)
	}

	// Dual-stack iptables Manager tolerates IPv4-only hosts (ip6tables unavailable)
	// and IPv6-only hosts (iptables unavailable), cleaning up only the applied stack.
	for _, failPrefix := range []string{"ip6tables ", "iptables "} {
		var applied, cleaned []string
		mgr, err := NewManager("linux", "server", "::", 40443, "iptables", func(cmd string) error {
			if strings.HasPrefix(cmd, failPrefix) {
				return errors.New("not supported")
			}
			if strings.Contains(cmd, " -I ") {
				applied = append(applied, cmd)
			} else if strings.Contains(cmd, " -D ") {
				cleaned = append(cleaned, cmd)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("NewManager dual-stack: %v", err)
		}
		if err := mgr.Apply(); err != nil {
			t.Fatalf("dual-stack Apply with %q failing should succeed: %v", failPrefix, err)
		}
		if len(applied) != 4 {
			t.Fatalf("expected 4 rules applied when %q fails, got %d", failPrefix, len(applied))
		}
		if err := mgr.Cleanup(); err != nil {
			t.Fatalf("dual-stack Cleanup failed: %v", err)
		}
		if len(cleaned) != 4 {
			t.Fatalf("expected 4 rules cleaned when %q fails, got %d", failPrefix, len(cleaned))
		}
	}
}

func TestDetectLinuxCandidatesAndBackend(t *testing.T) {
	fakeLookPath := func(present ...string) func(string) (string, error) {
		set := make(map[string]bool, len(present))
		for _, p := range present {
			set[p] = true
		}
		return func(bin string) (string, error) {
			if set[bin] {
				return "/usr/sbin/" + bin, nil
			}
			return "", exec.ErrNotFound
		}
	}

	cases := []struct {
		name    string
		present []string
		want    []string
		wantErr bool
	}{
		{name: "nft and iptables", present: []string{"nft", "iptables"}, want: []string{"nftables", "iptables"}},
		{name: "nft only", present: []string{"nft"}, want: []string{"nftables"}},
		{name: "iptables only", present: []string{"iptables"}, want: []string{"iptables"}},
		{name: "ip6tables only", present: []string{"ip6tables"}, want: []string{"iptables"}},
		{name: "none", present: nil, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := detectLinuxCandidates(fakeLookPath(tc.present...))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	if got, err := DetectBackend("windows"); err != nil || got != "netsh" {
		t.Fatalf("DetectBackend(windows) = (%q, %v), want (netsh, nil)", got, err)
	}
	if got, err := DetectBackend("darwin"); err != nil || got != "pf" {
		t.Fatalf("DetectBackend(darwin) = (%q, %v), want (pf, nil)", got, err)
	}
	if _, err := DetectBackend("plan9"); err == nil {
		t.Fatal("expected error for unsupported os")
	}
}

func TestAutoManagerFallbackFromNFTablesToIPTables(t *testing.T) {
	both := func(bin string) (string, error) {
		return "/usr/sbin/" + bin, nil
	}

	var cmds []string
	mgr, err := newAutoManager("linux", "server", "::", 443, func(cmd string) error {
		cmds = append(cmds, cmd)
		if strings.HasPrefix(cmd, "nft add ") {
			return errors.New("kernel lacks nf_tables")
		}
		return nil
	}, both)
	if err != nil {
		t.Fatalf("newAutoManager: %v", err)
	}
	if mgr.Backend() != "nftables" {
		t.Fatalf("initial Backend() = %q, want nftables", mgr.Backend())
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply with nft failure should fall back to iptables: %v", err)
	}
	if mgr.Backend() != "iptables" {
		t.Fatalf("after fallback Backend() = %q, want iptables", mgr.Backend())
	}

	// Verify partial nft table cleanup happened before iptables rules were applied.
	cleanupIdx, firstIPTablesIdx := -1, -1
	for i, c := range cmds {
		if c == "nft delete table inet kcp_over_tcp_443" {
			cleanupIdx = i
		}
		if firstIPTablesIdx == -1 && strings.HasPrefix(c, "iptables ") {
			firstIPTablesIdx = i
		}
	}
	if cleanupIdx == -1 || firstIPTablesIdx == -1 || cleanupIdx > firstIPTablesIdx {
		t.Fatalf("expected nft cleanup before iptables apply, cmds=%v", cmds)
	}

	// Verify Cleanup removes the iptables rules, not nftables.
	cmds = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup after fallback: %v", err)
	}
	if len(cmds) != 8 {
		t.Fatalf("expected 8 dual-stack iptables/ip6tables cleanup cmds, got %d: %v", len(cmds), cmds)
	}
	for _, c := range cmds {
		if !strings.Contains(c, " -D ") {
			t.Errorf("expected -D cleanup cmd, got %q", c)
		}
	}
}

func TestAutoMultiClientManagerFallbackAndFailure(t *testing.T) {
	both := func(bin string) (string, error) {
		return "/usr/sbin/" + bin, nil
	}
	targets := []Target{
		{IP: "203.0.113.10", Port: 443},
		{IP: "2001:db8::10", Port: 40443},
	}

	// nftables fails -> falls back to iptables across all targets
	var cmds []string
	mgr, err := newAutoMultiClientManager("linux", targets, func(cmd string) error {
		cmds = append(cmds, cmd)
		if strings.HasPrefix(cmd, "nft add rule ") {
			return errors.New("nft rule rejected")
		}
		return nil
	}, both)
	if err != nil {
		t.Fatalf("newAutoMultiClientManager: %v", err)
	}
	if err := mgr.Apply(); err != nil {
		t.Fatalf("Apply fallback failed: %v", err)
	}
	if mgr.Backend() != "iptables" {
		t.Fatalf("Backend() = %q, want iptables", mgr.Backend())
	}
	cmds = nil
	if err := mgr.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if len(cmds) != 8 {
		t.Fatalf("expected 8 cleanup cmds for 2 targets, got %d: %v", len(cmds), cmds)
	}

	// Both backends fail -> combined error surfaces both reasons
	mgrBothFail, err := newAutoMultiClientManager("linux", targets, func(cmd string) error {
		if strings.HasPrefix(cmd, "nft add ") {
			return errors.New("nft down")
		}
		if strings.HasPrefix(cmd, "iptables ") || strings.HasPrefix(cmd, "ip6tables ") {
			return errors.New("iptables down")
		}
		return nil
	}, both)
	if err != nil {
		t.Fatalf("newAutoMultiClientManager: %v", err)
	}
	err = mgrBothFail.Apply()
	if err == nil || !strings.Contains(err.Error(), "nft down") || !strings.Contains(err.Error(), "iptables down") {
		t.Fatalf("expected combined error with both backend failures, got %v", err)
	}
}

func TestIPTablesIdempotentCmd(t *testing.T) {
	in4 := "iptables -t raw -I PREROUTING -p tcp --dport 443 -j CT --notrack"
	want4 := "iptables -t raw -C PREROUTING -p tcp --dport 443 -j CT --notrack >/dev/null 2>&1 || iptables -t raw -I PREROUTING -p tcp --dport 443 -j CT --notrack"
	if got := iptablesIdempotentCmd(in4); got != want4 {
		t.Fatalf("iptablesIdempotentCmd(v4) = %q, want %q", got, want4)
	}

	in6 := "ip6tables -I OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP"
	want6 := "ip6tables -C OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP >/dev/null 2>&1 || ip6tables -I OUTPUT -p tcp --sport 443 --tcp-flags RST RST -j DROP"
	if got := iptablesIdempotentCmd(in6); got != want6 {
		t.Fatalf("iptablesIdempotentCmd(v6) = %q, want %q", got, want6)
	}

	delCmd := "iptables -I INPUT -p tcp --dport 443 -j DROP"
	delCmd = strings.Replace(delCmd, " -I ", " -D ", 1)
	if got := iptablesIdempotentCmd(delCmd); got != delCmd {
		t.Fatalf("delete command should be unchanged, got %q", got)
	}

	nftCmd := "nft add table inet kcp_over_tcp"
	if got := iptablesIdempotentCmd(nftCmd); got != nftCmd {
		t.Fatalf("nft command should be unchanged, got %q", got)
	}
}
