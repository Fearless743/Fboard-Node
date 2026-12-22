package config

import (
	"testing"
	"time"
)

func TestLoadAppliesDefaultsAndValidates(t *testing.T) {
	raw := []byte(`
psk: "secret-psk"
server_addr: "203.0.113.10:443"
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate(client) failed: %v", err)
	}
	if cfg.Cipher != "auto" {
		t.Errorf("Cipher = %q, want auto", cfg.Cipher)
	}
	if cfg.KCP.Mode != "fast2" {
		t.Errorf("KCP.Mode = %q, want fast2", cfg.KCP.Mode)
	}
	if cfg.KCP.MTU != 1350 {
		t.Errorf("KCP.MTU = %d, want 1350", cfg.KCP.MTU)
	}
	if cfg.KCP.DataShards != 0 || cfg.KCP.ParityShards != 0 {
		t.Errorf("FEC shards = %d/%d, want 0/0", cfg.KCP.DataShards, cfg.KCP.ParityShards)
	}
	if cfg.ConnNum != 1 {
		t.Errorf("ConnNum = %d, want 1", cfg.ConnNum)
	}
	if cfg.KeepaliveInterval != 20*time.Second {
		t.Errorf("KeepaliveInterval = %v, want 20s", cfg.KeepaliveInterval)
	}
	if cfg.SessionTimeout != 90*time.Second {
		t.Errorf("SessionTimeout = %v, want 90s", cfg.SessionTimeout)
	}
	if cfg.PendingLimit != 4096 {
		t.Errorf("PendingLimit = %d, want 4096", cfg.PendingLimit)
	}
	if cfg.PendingTimeout != 5*time.Second {
		t.Errorf("PendingTimeout = %v, want 5s", cfg.PendingTimeout)
	}
	if cfg.SOCKS5.Listen != "127.0.0.1:1080" {
		t.Errorf("SOCKS5.Listen = %q, want 127.0.0.1:1080", cfg.SOCKS5.Listen)
	}
	if !cfg.VerifyChecksumEnabled() {
		t.Errorf("VerifyChecksumEnabled = false, want true")
	}
	if cfg.KCP.AutoTuneEnabled() {
		t.Errorf("AutoTuneEnabled = true, want false for fast2 mode")
	}
}

func TestValidateRejectsInvalidConfig(t *testing.T) {
	cases := []struct {
		name string
		mode string
		yaml string
	}{
		{
			name: "missing psk",
			mode: "client",
			yaml: `server_addr: "203.0.113.10:443"`,
		},
		{
			name: "invalid cipher",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ncipher: rc4\n",
		},
		{
			name: "mtu too large",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 1436\n",
		},
		{
			name: "mtu too small",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 200\n",
		},
		{
			name: "mtu too large with fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 1435\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "hostname server addr",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"example.com:443\"\n",
		},
		{
			name: "ipv6 mtu too large",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\nkcp:\n  mtu: 1416\n",
		},
		{
			name: "ipv6 mtu too large with tls and fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\ntls:\n  enabled: true\nkcp:\n  mtu: 1404\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "mismatched local_ip family",
			mode: "client",
			yaml: "psk: s\nserver_addr: \"[2001:db8::1]:443\"\nlocal_ip: \"192.168.1.10\"\n",
		},
		{
			name: "partial fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  data_shards: 10\n  parity_shards: 0\n",
		},
		{
			name: "invalid kcp mode",
			mode: "server",
			yaml: "psk: s\nlisten_addr: 0.0.0.0:443\nkcp:\n  mode: turbo\n",
		},
		{
			name: "missing listen_addr for server",
			mode: "server",
			yaml: "psk: s\n",
		},
		{
			name: "invalid gateway mac",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ngateway_mac: not-a-mac\n",
		},
		{
			name: "invalid tls fingerprint",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\n  fingerprint: ie6\n",
		},
		{
			name: "mtu too large with tls",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\nkcp:\n  mtu: 1432\n",
		},
		{
			name: "mtu too large with tls and fec",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\ntls:\n  enabled: true\nkcp:\n  mtu: 1424\n  data_shards: 4\n  parity_shards: 2\n",
		},
		{
			name: "invalid vless uuid",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nvless:\n  listen: 0.0.0.0:10811\n  uuid: not-a-uuid\n",
		},
		{
			name: "duplicate endpoint inbound port",
			mode: "client",
			yaml: `
psk: shared-psk
endpoints:
  - name: a
    server_addr: 203.0.113.10:443
    vless: { listen: "0.0.0.0:10811", uuid: "11111111-2222-3333-4444-555555555555" }
  - name: b
    server_addr: 203.0.113.11:443
    vless: { listen: "0.0.0.0:10811", uuid: "11111111-2222-3333-4444-555555555555" }
`,
		},
		{
			name: "invalid http listen",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nhttp:\n  listen: not-a-host-port\n",
		},
		{
			name: "partial http auth",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nhttp:\n  listen: 127.0.0.1:10821\n  username: only-user\n",
		},
		{
			name: "duplicate http port across endpoints",
			mode: "client",
			yaml: `
psk: shared-psk
endpoints:
  - name: a
    server_addr: 203.0.113.10:443
    http: { listen: "127.0.0.1:10821" }
  - name: b
    server_addr: 203.0.113.11:443
    http: { listen: "127.0.0.1:10821" }
`,
		},
		{
			name: "duplicate http and socks5 port on single endpoint",
			mode: "client",
			yaml: `
psk: s
server_addr: 203.0.113.10:443
socks5: { listen: "127.0.0.1:1080" }
http: { listen: "127.0.0.1:1080" }
`,
		},
		{
			name: "max_bandwidth_mbps out of range",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_bandwidth_mbps: 10001\n",
		},
		{
			name: "negative max_bandwidth_mbps",
			mode: "client",
			yaml: "psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mode: brutal\n  max_bandwidth_mbps: -5\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("unexpected Parse error: %v", err)
			}
			if err := cfg.Validate(tc.mode); err == nil {
				t.Errorf("expected Validate(%q) error for case %q, got nil", tc.mode, tc.name)
			}
		})
	}
}

func TestMultiEndpointInheritanceAndValidation(t *testing.T) {
	raw := []byte(`
psk: shared-psk
cipher: aes-256-gcm
tls:
  enabled: true
  sni: www.microsoft.com
kcp:
  mode: fast2
  mtu: 1350
  data_shards: 10
  parity_shards: 3
clash_provider:
  listen: 0.0.0.0:18080
  public_host: 192.168.1.4
endpoints:
  - name: vm-vless
    server_addr: 203.0.113.10:40443
    vless:
      listen: 0.0.0.0:10811
      uuid: 11111111-2222-3333-4444-555555555555
  - name: sb-vless
    server_addr: 203.0.113.20:40443
    vless:
      listen: 0.0.0.0:10812
      uuid: 11111111-2222-3333-4444-555555555555
    forward:
      listen: 127.0.0.1:10443
      target: 127.0.0.1:443
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate(client) failed: %v", err)
	}
	eps := cfg.ResolvedEndpoints()
	if len(eps) != 2 {
		t.Fatalf("len(ResolvedEndpoints) = %d, want 2", len(eps))
	}
	if eps[0].PSK != "shared-psk" || !eps[0].TLS.Enabled || eps[0].KCP.DataShards != 10 {
		t.Errorf("endpoint 0 did not inherit top-level defaults: %+v", eps[0])
	}
	if eps[0].SOCKS5.Listen != "" {
		t.Errorf("endpoint 0 should not force default socks5 listen, got %q", eps[0].SOCKS5.Listen)
	}
}

func TestHTTPInboundSingleAndMultiEndpoint(t *testing.T) {
	singleRaw := []byte(`
psk: secret-psk
server_addr: 203.0.113.10:40443
http:
  listen: 127.0.0.1:10821
`)
	scfg, err := Parse(singleRaw)
	if err != nil {
		t.Fatalf("Parse single http: %v", err)
	}
	if err := scfg.Validate("client"); err != nil {
		t.Fatalf("Validate single http: %v", err)
	}
	if scfg.SOCKS5.Listen != "" {
		t.Errorf("single http-only config should not default socks5.listen, got %q", scfg.SOCKS5.Listen)
	}
	if scfg.HTTP.Listen != "127.0.0.1:10821" {
		t.Errorf("HTTP.Listen = %q, want 127.0.0.1:10821", scfg.HTTP.Listen)
	}

	multiRaw := []byte(`
psk: shared-psk
http:
  username: shared-user
  password: shared-pass
endpoints:
  - name: node-a
    server_addr: 203.0.113.10:40443
    vless:
      listen: 127.0.0.1:10811
      uuid: 11111111-2222-3333-4444-555555555555
    http:
      listen: 127.0.0.1:10821
  - name: node-b
    server_addr: 203.0.113.20:40443
    http:
      listen: 127.0.0.1:10822
      username: custom-user
      password: custom-pass
  - name: node-c
    server_addr: 203.0.113.30:40443
    vless:
      listen: 127.0.0.1:10813
      uuid: 11111111-2222-3333-4444-555555555555
`)
	mcfg, err := Parse(multiRaw)
	if err != nil {
		t.Fatalf("Parse multi http: %v", err)
	}
	if err := mcfg.Validate("client"); err != nil {
		t.Fatalf("Validate multi http: %v", err)
	}
	eps := mcfg.ResolvedEndpoints()
	if len(eps) != 3 {
		t.Fatalf("len(eps) = %d, want 3", len(eps))
	}
	if eps[0].HTTP.Listen != "127.0.0.1:10821" || eps[0].HTTP.Username != "shared-user" || eps[0].HTTP.Password != "shared-pass" {
		t.Errorf("node-a HTTP mismatch: %+v", eps[0].HTTP)
	}
	if eps[1].HTTP.Listen != "127.0.0.1:10822" || eps[1].HTTP.Username != "custom-user" || eps[1].HTTP.Password != "custom-pass" {
		t.Errorf("node-b HTTP mismatch: %+v", eps[1].HTTP)
	}
	if eps[2].HTTP.Listen != "" {
		t.Errorf("node-c should not enable http inbound, got %+v", eps[2].HTTP)
	}
}

func TestAutoTuneDefaultsValidationAndInheritance(t *testing.T) {
	// 1. Brutal mode defaults auto_tune=true and selects 8192 window when bandwidth_mbps=0.
	brutalZeroRaw := []byte(`
psk: shared-psk
server_addr: 203.0.113.10:40443
kcp:
  mode: brutal
`)
	cfg, err := Parse(brutalZeroRaw)
	if err != nil {
		t.Fatalf("Parse brutalZero: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate brutalZero: %v", err)
	}
	if !cfg.KCP.AutoTuneEnabled() {
		t.Fatalf("expected brutal mode to default AutoTuneEnabled() = true")
	}
	if cfg.KCP.SndWnd != 8192 || cfg.KCP.RcvWnd != 8192 {
		t.Fatalf("brutal auto_tune with bandwidth=0 should default window to 8192, got %d/%d", cfg.KCP.SndWnd, cfg.KCP.RcvWnd)
	}

	// 2. Multi-endpoint inheritance of auto_tune, max_bandwidth_mbps, and window re-evaluation.
	multiRaw := []byte(`
psk: shared-psk
kcp:
  mode: brutal
  bandwidth_mbps: 200
  max_bandwidth_mbps: 1200
  auto_tune: true
endpoints:
  - name: inherit-ep
    server_addr: 203.0.113.10:40443
    socks5: { listen: "127.0.0.1:1081" }
    kcp:
      data_shards: 10
      parity_shards: 3
  - name: fast-ep
    server_addr: 203.0.113.20:40443
    socks5: { listen: "127.0.0.1:1082" }
    kcp:
      bandwidth_mbps: 600
  - name: disabled-ep
    server_addr: 203.0.113.30:40443
    socks5: { listen: "127.0.0.1:1083" }
    kcp:
      auto_tune: false
      max_bandwidth_mbps: 900
`)
	mcfg, err := Parse(multiRaw)
	if err != nil {
		t.Fatalf("Parse multiRaw: %v", err)
	}
	if err := mcfg.Validate("client"); err != nil {
		t.Fatalf("Validate multiRaw: %v", err)
	}
	eps := mcfg.ResolvedEndpoints()
	if len(eps) != 3 {
		t.Fatalf("len(eps) = %d, want 3", len(eps))
	}
	if !eps[0].KCP.AutoTuneEnabled() || eps[0].KCP.MaxBandwidthMbps != 1200 || eps[0].KCP.SndWnd != 4096 || eps[0].KCP.RcvWnd != 4096 {
		t.Fatalf("inherit-ep mismatch: %+v", eps[0].KCP)
	}
	if !eps[1].KCP.AutoTuneEnabled() || eps[1].KCP.MaxBandwidthMbps != 1200 || eps[1].KCP.SndWnd != 8192 || eps[1].KCP.RcvWnd != 8192 {
		t.Fatalf("fast-ep mismatch (expected 8192 window for 600M override): %+v", eps[1].KCP)
	}
	if eps[2].KCP.AutoTuneEnabled() || eps[2].KCP.MaxBandwidthMbps != 900 {
		t.Fatalf("disabled-ep mismatch: %+v", eps[2].KCP)
	}
}

func TestValidateIPv6Configs(t *testing.T) {
	cli, err := Parse([]byte(`
psk: secret
server_addr: "[2001:db8::10]:443"
local_ip: "2001:db8::2"
tls:
  enabled: true
kcp:
  mtu: 1403
  data_shards: 4
  parity_shards: 2
`))
	if err != nil {
		t.Fatalf("Parse IPv6 client: %v", err)
	}
	if err := cli.Validate("client"); err != nil {
		t.Fatalf("Validate IPv6 client failed: %v", err)
	}

	srv, err := Parse([]byte(`
psk: secret
listen_addr: "[::]:443"
kcp:
  mtu: 1415
`))
	if err != nil {
		t.Fatalf("Parse IPv6 server: %v", err)
	}
	if err := srv.Validate("server"); err != nil {
		t.Fatalf("Validate IPv6 server failed: %v", err)
	}
}

func TestStripeConnsSettingAutoAndOverrides(t *testing.T) {
	// Omitted, 0, and "auto" all enable AutoStripeEnabled() with ConnNum defaulting to 1.
	for _, snippet := range []string{
		"",
		"stripe_conns: 0\n",
		"stripe_conns: auto\n",
		"stripe_conns: \"AUTO\"\n",
	} {
		cfg, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\n" + snippet))
		if err != nil {
			t.Fatalf("Parse(%q): %v", snippet, err)
		}
		if err := cfg.Validate("client"); err != nil {
			t.Fatalf("Validate(%q): %v", snippet, err)
		}
		if !cfg.AutoStripeEnabled() || cfg.StripeConns != 0 || cfg.ConnNum != 1 {
			t.Fatalf("snippet %q got Auto=%v Stripe=%d ConnNum=%d, want (true, 0, 1)",
				snippet, cfg.AutoStripeEnabled(), cfg.StripeConns, cfg.ConnNum)
		}
	}

	// Explicit pinned counts.
	cfgPin, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\nstripe_conns: 3\n"))
	if err != nil {
		t.Fatalf("Parse pinned: %v", err)
	}
	if cfgPin.AutoStripeEnabled() || cfgPin.StripeConns != 3 || cfgPin.ConnNum != 3 {
		t.Fatalf("pinned got Auto=%v Stripe=%d ConnNum=%d, want (false, 3, 3)",
			cfgPin.AutoStripeEnabled(), cfgPin.StripeConns, cfgPin.ConnNum)
	}

	// Multi-endpoint overrides from top-level stripe_conns: 3 to auto and 1.
	multi, err := Parse([]byte(`
psk: shared
stripe_conns: 3
endpoints:
  - name: inherit
    server_addr: 203.0.113.10:443
    socks5: { listen: "127.0.0.1:1081" }
  - name: opt-auto
    server_addr: 203.0.113.11:443
    stripe_conns: auto
    socks5: { listen: "127.0.0.1:1082" }
  - name: opt-one
    server_addr: 203.0.113.12:443
    stripe_conns: 1
    socks5: { listen: "127.0.0.1:1083" }
`))
	if err != nil {
		t.Fatalf("Parse multi: %v", err)
	}
	if err := multi.Validate("client"); err != nil {
		t.Fatalf("Validate multi: %v", err)
	}
	eps := multi.ResolvedEndpoints()
	if eps[0].AutoStripeEnabled() || eps[0].StripeConns != 3 {
		t.Fatalf("inherit expected pinned 3, got Auto=%v Stripe=%d", eps[0].AutoStripeEnabled(), eps[0].StripeConns)
	}
	if !eps[1].AutoStripeEnabled() || eps[1].StripeConns != 0 {
		t.Fatalf("opt-auto expected auto (0), got Auto=%v Stripe=%d", eps[1].AutoStripeEnabled(), eps[1].StripeConns)
	}
	if eps[2].AutoStripeEnabled() || eps[2].StripeConns != 1 {
		t.Fatalf("opt-one expected pinned 1, got Auto=%v Stripe=%d", eps[2].AutoStripeEnabled(), eps[2].StripeConns)
	}

	// Invalid values rejected.
	for _, bad := range []string{"stripe_conns: bogus\n", "stripe_conns: 9\n", "stripe_conns: -1\n"} {
		cfg, err := Parse([]byte("psk: s\nserver_addr: 203.0.113.10:443\n" + bad))
		if err == nil {
			err = cfg.Validate("client")
		}
		if err == nil {
			t.Fatalf("expected error for %q, got nil", bad)
		}
	}
}
