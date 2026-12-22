package xray

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/panel"
)

var testKernelCfg = config.KernelConfig{
	LogLevel: "warn",
}

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"},
	{ID: 5, UUID: "4d5965c8-a60c-452a-a943-af83ec0bb0db"},
}

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "protocol": "dns"}, // Local static override
		},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"address": "1.2.3.4"}}, // Panel override
		},
	}

	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	// Since we overrode both 'direct' and 'block', the result should contain
	// exactly these two custom outbounds, without auto-generated defaults.
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := o["tag"].(string)
		if tag == "direct" {
			foundDirect = true
			if o["protocol"] != "socks" {
				t.Errorf("expected 'direct' protocol to be 'socks' (panel priority), got %v", o["protocol"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["protocol"] != "dns" {
				t.Errorf("expected 'block' protocol to be 'dns' (static config priority), got %v", o["protocol"])
			}
		}
	}

	if !foundDirect || !foundBlock {
		t.Errorf("missing outbounds: direct=%v, block=%v", foundDirect, foundBlock)
	}
}

func TestBuildConfig_AllProtocols_ValidJSON(t *testing.T) {
	protocols := []struct {
		name string
		nc   panel.NodeConfig
	}{
		{
			name: "vmess",
			nc: panel.NodeConfig{
				Protocol:   "vmess",
				ServerPort: 10086,
				Network:    "ws",
				TLS:        1,
				NetworkSettings: map[string]interface{}{
					"path": "/vmess",
					"host": "example.com",
				},
			},
		},
		{
			name: "vless",
			nc: panel.NodeConfig{
				Protocol:   "vless",
				ServerPort: 443,
				Network:    "tcp",
				TLS:        2,
				Flow:       "xtls-rprx-vision",
				TLSSettings: map[string]interface{}{
					"private_key": "test-pk",
					"short_id":    "abcd",
					"server_name": "www.example.com",
					"dest":        "www.example.com:443",
				},
			},
		},
		{
			name: "trojan",
			nc: panel.NodeConfig{
				Protocol:   "trojan",
				ServerPort: 443,
				Network:    "grpc",
				TLS:        1,
				ServerName: "example.com",
				NetworkSettings: map[string]interface{}{
					"service_name": "trojan-grpc",
				},
			},
		},
		{
			name: "shadowsocks-aes",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "aes-128-gcm",
			},
		},
		{
			name: "shadowsocks-2022",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "2022-blake3-aes-128-gcm",
				ServerKey:  "test-server-key",
			},
		},
		{
			name: "socks",
			nc: panel.NodeConfig{
				Protocol:   "socks",
				ServerPort: 1080,
			},
		},
		{
			name: "http",
			nc: panel.NodeConfig{
				Protocol:   "http",
				ServerPort: 8080,
			},
		},
		{
			name: "sudoku",
			nc: panel.NodeConfig{
				Protocol:   "sudoku",
				ServerPort: 8443,
				ServerKey:  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
				SudokuConfig: &panel.SudokuConfig{
					AEADMethod: "chacha20-poly1305",
					TableType:  "prefer_entropy",
				},
			},
		},
		{
			name: "shadowquic",
			nc: panel.NodeConfig{
				Protocol:    "shadowquic",
				ServerPort:  443,
				JLSUpstream: "www.cloudflare.com:443",
				ServerName:  "www.cloudflare.com",
				ZeroRTT:     true,
				ALPN:        []string{"h3"},
			},
		},
		{
			name: "trusttunnel",
			nc: panel.NodeConfig{
				Protocol:                    "trusttunnel",
				ServerPort:                  443,
				TrustTunnelHostname:         "vpn.example.com",
				TrustTunnelUpstreamProtocol: "http2",
			},
		},
		{
			name: "masque",
			nc: panel.NodeConfig{
				Protocol:                 "masque",
				ServerPort:               443,
				MasqueAddresses:          []string{"10.99.0.1/24"},
				MasquePath:               "/.well-known/masque/ip/",
				MasqueMTU:                1280,
				MasqueServerName:         "vpn.example.com",
				MasqueEndpointPrivateKey: "test-endpoint-key-pem",
			},
		},
		{
			name: "snell",
			nc: panel.NodeConfig{
				Protocol:     "snell",
				ServerPort:   930,
				SnellVersion: 5,
				SnellPSK:     "snell-server-psk",
				SnellObfs:    "http",
			},
		},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(testKernelCfg, testNodeSpec(&tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}

			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			// Check required top-level fields
			for _, key := range []string{"log", "stats", "policy", "outbounds", "routing"} {
				if _, ok := parsed[key]; !ok {
					t.Errorf("missing top-level key: %s", key)
				}
			}

			if _, ok := parsed["inbounds"]; !ok {
				t.Error("missing inbounds")
			}

			t.Logf("config size: %d bytes", len(data))
		})
	}
}

func TestBuildSnellInbound(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:     "snell",
		ServerPort:   930,
		SnellVersion: 6,
		SnellPSK:     "snell-server-psk",
		SnellV6Mode:  "unshaped",
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	inbounds, ok := cfg["inbounds"].([]M)
	if !ok || len(inbounds) != 1 {
		t.Fatalf("expected one inbound, got %#v", cfg["inbounds"])
	}
	inbound := inbounds[0]
	if inbound["protocol"] != "snell" {
		t.Fatalf("unexpected protocol: %v", inbound["protocol"])
	}
	settings, ok := inbound["settings"].(M)
	if !ok {
		t.Fatalf("missing settings: %#v", inbound["settings"])
	}
	if settings["version"] != int32(6) && settings["version"] != 6 {
		t.Fatalf("unexpected version: %v", settings["version"])
	}
	if settings["psk"] != "snell-server-psk" {
		t.Fatalf("unexpected psk: %v", settings["psk"])
	}
	if settings["v6_mode"] != "unshaped" {
		t.Fatalf("unexpected v6 mode: %v", settings["v6_mode"])
	}
	clients, ok := settings["clients"].([]M)
	if !ok || len(clients) != len(testUsers) {
		t.Fatalf("unexpected clients: %#v", settings["clients"])
	}
	for _, client := range clients {
		if client["user_key"] == "" || client["email"] == "" {
			t.Fatalf("incomplete snell client: %#v", client)
		}
	}
}

func TestBuildConfig_VMess_Users(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})

	if ib["protocol"] != "vmess" {
		t.Errorf("expected protocol vmess, got %v", ib["protocol"])
	}

	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})

	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}

	c1 := clients[0].(map[string]interface{})
	if c1["email"] != "user@1" {
		t.Errorf("expected email user@1, got %v", c1["email"])
	}
	if c1["id"] != "279d4f89-3a2c-488d-a67c-2d39a72acdde" {
		t.Errorf("unexpected UUID: %v", c1["id"])
	}
}

func TestBuildConfig_VLESS_Flow(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"server_name": "example.com",
		},
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})
	c1 := clients[0].(map[string]interface{})

	if c1["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected flow xtls-rprx-vision, got %v", c1["flow"])
	}

	ss := ib["streamSettings"].(map[string]interface{})
	if ss["security"] != "reality" {
		t.Errorf("expected security reality, got %v", ss["security"])
	}
}

func TestBuildRouting_Default(t *testing.T) {
	routing := buildRouting(nil, nil, nil)
	rules := routing["rules"].([]M)

	if len(rules) != 1 {
		t.Fatalf("expected 1 default rule, got %d", len(rules))
	}

	if rules[0]["outboundTag"] != "block" {
		t.Errorf("expected block outbound, got %v", rules[0]["outboundTag"])
	}
	ips := rules[0]["ip"].([]string)
	if len(ips) < 5 {
		t.Errorf("expected multiple private CIDRs, got %d", len(ips))
	}
}

func TestBuildRouting_WithRules(t *testing.T) {
	rules := []panel.RouteRule{
		{
			ID:     1,
			Match:  []string{"*.baidu.com", "*.qq.com", "10.0.0.0/8"},
			Action: "block",
		},
		{
			ID:     2,
			Match:  []string{"*.google.com"},
			Action: "direct",
		},
	}

	routing := buildRouting(testRouteRules(rules), nil, nil)
	xrayRules := routing["rules"].([]M)

	// 1 default + 2 domain rules + 1 IP rule = 4
	if len(xrayRules) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(xrayRules))
	}

	// Rule 1: domains block
	r1 := xrayRules[1]
	domains := r1["domain"].([]string)
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}
	if domains[0] != "domain:baidu.com" || domains[1] != "domain:qq.com" {
		t.Errorf("unexpected domains: %v", domains)
	}
	if r1["outboundTag"] != "block" {
		t.Errorf("expected block, got %v", r1["outboundTag"])
	}

	// Rule 2: IP block
	r2 := xrayRules[2]
	ips := r2["ip"].([]string)
	if len(ips) != 1 || ips[0] != "10.0.0.0/8" {
		t.Errorf("unexpected IPs: %v", ips)
	}

	// Rule 3: direct
	r3 := xrayRules[3]
	if r3["outboundTag"] != "direct" {
		t.Errorf("expected direct, got %v", r3["outboundTag"])
	}
}

func TestBuildRouting_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "proxy-web",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				Ports:          []string{"80", "443-445"},
				Networks:       []string{"tcp", "udp"},
				SourceCIDRs:    []string{"192.168.1.0/24"},
				SourcePorts:    []string{"1000-1002"},
			},
			Action: model.RouteAction{Type: "route", Target: "warp-jp"},
		},
	}

	routing := buildRouting(nil, customRules, nil)
	xrayRules := routing["rules"].([]M)
	if len(xrayRules) != 6 {
		t.Fatalf("expected 6 rules, got %d", len(xrayRules))
	}
	if xrayRules[0]["outboundTag"] != "warp-jp" {
		t.Fatalf("expected first custom outbound warp-jp, got %v", xrayRules[0]["outboundTag"])
	}
	if got := xrayRules[0]["domain"].([]string); len(got) != 2 || got[0] != "full.example.com" || got[1] != "domain:example.org" {
		t.Fatalf("unexpected custom domains: %v", got)
	}
	if got := xrayRules[1]["port"]; got != "80,443-445" {
		t.Fatalf("unexpected port matcher: %v", got)
	}
	if got := xrayRules[2]["network"]; got != "tcp,udp" {
		t.Fatalf("unexpected network matcher: %v", got)
	}
	if got := xrayRules[3]["source"].([]string); len(got) != 1 || got[0] != "192.168.1.0/24" {
		t.Fatalf("unexpected source cidr matcher: %v", got)
	}
	if got := xrayRules[4]["sourcePort"]; got != "1000-1002" {
		t.Fatalf("unexpected source port matcher: %v", got)
	}
}

func TestBuildRouting_StructuredCustomRulesRemainFirst(t *testing.T) {
	raw := []map[string]any{{"type": "field", "domain": []string{"keyword:raw"}, "outboundTag": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	routing := buildRouting(nil, custom, raw)
	xrayRules := routing["rules"].([]M)
	if xrayRules[0]["outboundTag"] != "direct" {
		t.Fatalf("expected structured rule first, got %v", xrayRules[0]["outboundTag"])
	}
	if xrayRules[1]["outboundTag"] != "raw-tag" {
		t.Fatalf("expected raw custom rule second, got %v", xrayRules[1]["outboundTag"])
	}
}

func TestBuildConfig_LogLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"debug", "debug"},
		{"info", "info"},
		{"warn", "warning"},
		{"error", "error"},
		{"", "warning"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := xrayLogLevel(tc.input)
			if result != tc.expected {
				t.Errorf("xrayLogLevel(%q) = %q, want %q", tc.input, result, tc.expected)
			}
		})
	}
}

func TestBuildConfig_StatsEnabled(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	// Verify stats is enabled
	if _, ok := parsed["stats"]; !ok {
		t.Error("stats not enabled")
	}

	// Verify policy enables user stats and memory-oriented defaults.
	policy := parsed["policy"].(map[string]interface{})
	levels := policy["levels"].(map[string]interface{})
	level0 := levels["0"].(map[string]interface{})

	if v, ok := level0["statsUserUplink"]; !ok || v != true {
		t.Error("statsUserUplink not enabled")
	}
	if v, ok := level0["statsUserDownlink"]; !ok || v != true {
		t.Error("statsUserDownlink not enabled")
	}
	// bufferSize is in KiB; default 16 keeps per-conn pipe caps low.
	if v, ok := level0["bufferSize"]; !ok {
		t.Error("bufferSize not set")
	} else {
		switch n := v.(type) {
		case int:
			if n != 16 {
				t.Errorf("bufferSize = %d, want 16", n)
			}
		case float64:
			if int(n) != 16 {
				t.Errorf("bufferSize = %v, want 16", n)
			}
		default:
			t.Errorf("bufferSize type %T = %v, want 16", v, v)
		}
	}
	system := policy["system"].(map[string]interface{})
	for _, key := range []string{
		"statsInboundUplink", "statsInboundDownlink",
		"statsOutboundUplink", "statsOutboundDownlink",
	} {
		if v, ok := system[key]; ok && v == true {
			t.Errorf("system.%s should be false to avoid per-conn CounterConnection wrappers", key)
		}
	}
}

func TestBuildConfig_BufferSizeOverride(t *testing.T) {
	kcfg := config.KernelConfig{LogLevel: "warn", BufferSize: 64}
	nc := panel.NodeConfig{Protocol: "vmess", ServerPort: 10086}
	cfg := buildConfig(kcfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	level0 := cfg["policy"].(M)["levels"].(M)["0"].(M)
	if level0["bufferSize"] != 64 {
		t.Errorf("bufferSize = %v, want 64", level0["bufferSize"])
	}
}

func TestMergeCustomXrayPolicy_PartialOverride(t *testing.T) {
	cfg := M{
		"policy": M{
			"levels": M{
				"0": M{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
					"bufferSize":        16,
				},
			},
			"system": M{
				"statsInboundUplink": false,
			},
		},
	}
	mergeCustomXrayPolicy(cfg, map[string]any{
		"levels": map[string]any{
			"0": map[string]any{
				"bufferSize": 128,
				"connIdle":   60,
			},
		},
		"system": map[string]any{
			"statsInboundUplink": true,
		},
	})
	level0 := cfg["policy"].(M)["levels"].(M)["0"].(M)
	if level0["bufferSize"] != 128 {
		t.Errorf("bufferSize = %v, want 128", level0["bufferSize"])
	}
	if level0["statsUserUplink"] != true {
		t.Error("statsUserUplink should be preserved across partial policy merge")
	}
	if level0["connIdle"] != 60 {
		t.Errorf("connIdle = %v, want 60", level0["connIdle"])
	}
	system := cfg["policy"].(M)["system"].(M)
	if system["statsInboundUplink"] != true {
		t.Error("system.statsInboundUplink should be overridden to true")
	}
}

func TestBuildConfig_Shadowsocks_MultiUserTraditional(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "aes-128-gcm",
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["method"] != "aes-128-gcm" {
		t.Errorf("expected method aes-128-gcm, got %v", settings["method"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != len(testUsers) {
		t.Fatalf("expected %d clients, got %d", len(testUsers), len(clients))
	}
	c0 := clients[0].(map[string]interface{})
	if c0["method"] != "aes-128-gcm" {
		t.Errorf("expected per-user method aes-128-gcm, got %v", c0["method"])
	}
	if c0["password"] != testUsers[0].UUID {
		t.Errorf("expected password %s, got %v", testUsers[0].UUID, c0["password"])
	}
}

func TestBuildConfig_Shadowsocks_MultiUser(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "c2VydmVyLWtleS0xMjM0NQ==",
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["password"] != "c2VydmVyLWtleS0xMjM0NQ==" {
		t.Errorf("expected server key, got %v", settings["password"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}
}

func TestBuildConfig_SocksStats(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "socks",
		ServerPort: 1080,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	accounts := settings["accounts"].([]interface{})

	if len(accounts) == 0 {
		t.Fatal("no accounts in socks config")
	}

	a1 := accounts[0].(map[string]interface{})
	if a1["email"] != "user@1" {
		t.Errorf("expected email user@1 for socks account, got %v", a1["email"])
	}
}

func TestEchPEMToBase64(t *testing.T) {
	// Valid ECH KEYS PEM
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	result := echPEMToBase64([]byte(pemStr))
	expected := base64.StdEncoding.EncodeToString(rawBytes)
	if result != expected {
		t.Errorf("echPEMToBase64 got %q, want %q", result, expected)
	}

	// Wrong PEM type should return empty
	wrongBlock := &pem.Block{Type: "ECH CONFIGS", Bytes: rawBytes}
	wrongPEM := string(pem.EncodeToMemory(wrongBlock))
	if got := echPEMToBase64([]byte(wrongPEM)); got != "" {
		t.Errorf("echPEMToBase64 should reject ECH CONFIGS, got %q", got)
	}

	// Invalid PEM should return empty
	if got := echPEMToBase64([]byte("-----BEGIN GARBAGE-----\nwhat\n-----END GARBAGE-----")); got != "" {
		t.Errorf("echPEMToBase64 should reject invalid PEM, got %q", got)
	}

	// Raw base64 passthrough
	raw := "AAQDQKDIAAMD"
	if got := echPEMToBase64([]byte(raw)); got != raw {
		t.Errorf("echPEMToBase64 raw passthrough: got %q, want %q", got, raw)
	}
}

func TestExtractECHServerKeys(t *testing.T) {
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	tests := []struct {
		name   string
		tls    map[string]interface{}
		expect string
	}{
		{"no ech", map[string]interface{}{}, ""},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false, "key": pemStr}}, ""},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true, "key": pemStr}}, base64.StdEncoding.EncodeToString(rawBytes)},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractECHServerKeys(tt.tls)
			if got != tt.expect {
				t.Errorf("got %q, want %q", got, tt.expect)
			}
		})
	}
}

func TestNormalizeSS2022Key(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		keySize int
		want    string // empty means expect same as raw
	}{
		{"valid base64 16 bytes", "c2VydmVyLWtleS0xMjM0NQ==", 16, ""},
		{"valid base64 32 bytes", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", 32, ""},
		{"raw string 16 bytes", "server-key-12345", 16, "c2VydmVyLWtleS0xMjM0NQ=="},
		{"short raw", "short", 16, "c2hvcnQAAAAAAAAAAAAAAA=="},
		{"empty string", "", 16, ""},
		{"hex key 16 bytes", "7365727665722d6b65792d3132333435", 16, "c2VydmVyLWtleS0xMjM0NQ=="},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeSS2022Key(tt.raw, tt.keySize)
			expected := tt.want
			if expected == "" {
				expected = tt.raw
			}
			if got != expected {
				t.Errorf("normalizeSS2022Key(%q, %d) = %q, want %q", tt.raw, tt.keySize, got, expected)
			}
			// Verify result is valid base64 that decodes to correct length
			if got != "" {
				decoded, err := base64.StdEncoding.DecodeString(got)
				if err != nil {
					t.Errorf("result %q is not valid base64: %v", got, err)
				}
				if len(decoded) != tt.keySize {
					t.Errorf("decoded length = %d, want %d", len(decoded), tt.keySize)
				}
			}
		})
	}
}

func TestBuildSudokuInbound(t *testing.T) {
	padMin, padMax := 5, 15
	pure := true
	nc := &model.NodeSpec{
		Protocol:   "sudoku",
		ServerPort: 8443,
		ServerKey:  "aabbccdd",
		SudokuConfig: &model.SudokuConfig{
			AEADMethod:         "chacha20-poly1305",
			PaddingMin:         &padMin,
			PaddingMax:         &padMax,
			TableType:          "prefer_entropy",
			EnablePureDownlink: &pure,
			HTTPMaskMode:       "legacy",
		},
	}
	users := []model.UserSpec{{ID: 1, UUID: "deadbeef"}}
	in := buildInbound(nc, users, kernel.TLSCert{})
	if in == nil {
		t.Fatal("expected sudoku inbound")
	}
	if in["protocol"] != "sudoku" {
		t.Fatalf("protocol: %v", in["protocol"])
	}
	settings := in["settings"].(M)
	if settings["key"] != "aabbccdd" {
		t.Fatalf("key: %v", settings["key"])
	}
	clients := settings["clients"].([]M)
	if len(clients) != 1 || clients[0]["private_key"] != "deadbeef" {
		t.Fatalf("clients: %#v", clients)
	}
}

// sudoku behind Cloudflare (httpmask ws + tls:false, CF plaintext origin
// pull): the inbound must stay plaintext TCP even when the node holds cert
// material for other protocols. Enabling outer stream TLS here breaks both
// the CDN's plain-HTTP origin pull and direct tls:false clients, since one
// TCP port cannot serve TLS and non-TLS at once.
func TestBuildSudoku_WithCert_StaysPlaintext(t *testing.T) {
	httpMaskTLS := false
	nc := &model.NodeSpec{
		Protocol:   "sudoku",
		ServerPort: 443,
		ServerKey:  "aabbccdd",
		SudokuConfig: &model.SudokuConfig{
			AEADMethod:   "chacha20-poly1305",
			HTTPMaskMode: "ws",
			HTTPMaskTLS:  &httpMaskTLS,
			HTTPMaskHost: "m1stb9eo.421895.xyz",
			PathRoot:     "jxvJIrLU",
		},
	}
	users := []model.UserSpec{{ID: 1, UUID: "deadbeef"}}
	tc := kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}
	in := buildInbound(nc, users, tc)
	if in == nil {
		t.Fatal("expected sudoku inbound")
	}
	ss := in["streamSettings"].(M)
	if ss["network"] != "tcp" {
		t.Fatalf("network: %v", ss["network"])
	}
	if sec, ok := ss["security"]; ok && sec != "" && sec != "none" {
		t.Fatalf("security must be absent/plaintext with cert, got: %v", sec)
	}
	if _, ok := ss["tlsSettings"]; ok {
		t.Fatalf("tlsSettings must be absent with cert: %v", ss)
	}
	settings := in["settings"].(M)
	if settings["http_mask_tls"] != false {
		t.Fatalf("http_mask_tls: %v", settings["http_mask_tls"])
	}
	if settings["http_mask_host"] != "m1stb9eo.421895.xyz" {
		t.Fatalf("http_mask_host: %v", settings["http_mask_host"])
	}
	if settings["path_root"] != "jxvJIrLU" {
		t.Fatalf("path_root: %v", settings["path_root"])
	}
}

func TestBuildShadowQUICInbound(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:          "shadowquic",
		ServerPort:        443,
		JLSUpstream:       "www.cloudflare.com:443",
		ServerName:        "www.cloudflare.com",
		ZeroRTT:           true,
		CongestionControl: "bbr",
		ALPN:              []string{"h3"},
	}
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	in := buildInbound(nc, users, kernel.TLSCert{})
	if in == nil {
		t.Fatal("expected shadowquic inbound")
	}
	if in["protocol"] != "shadowquic" {
		t.Fatalf("protocol: %v", in["protocol"])
	}
	settings := in["settings"].(M)
	clients := settings["clients"].([]M)
	if len(clients) != 1 || clients[0]["username"] != users[0].UUID || clients[0]["password"] != users[0].UUID {
		t.Fatalf("clients: %#v", clients)
	}
	ss := in["streamSettings"].(M)
	if ss["network"] != "shadowquic" {
		t.Fatalf("network: %v", ss["network"])
	}
	sq := ss["shadowquicSettings"].(M)
	if sq["jlsUpstream"] != "www.cloudflare.com:443" {
		t.Fatalf("jlsUpstream: %v", sq["jlsUpstream"])
	}
	if sq["zeroRtt"] != true {
		t.Fatalf("zeroRtt: %v", sq["zeroRtt"])
	}
	if sq["serverName"] != "www.cloudflare.com" {
		t.Fatalf("serverName: %v", sq["serverName"])
	}
}

func TestBuildTrustTunnelInbound(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:                    "trusttunnel",
		ServerPort:                  443,
		TrustTunnelHostname:         "vpn.example.com",
		TrustTunnelUpstreamProtocol: "http2",
	}
	users := []model.UserSpec{{ID: 7, UUID: "11111111-1111-1111-1111-111111111111"}}
	tc := kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}
	in := buildInbound(nc, users, tc)
	if in == nil {
		t.Fatal("expected trusttunnel inbound")
	}
	if in["protocol"] != "trusttunnel" {
		t.Fatalf("protocol: %v", in["protocol"])
	}
	settings := in["settings"].(M)
	clients := settings["clients"].([]M)
	if len(clients) != 1 || clients[0]["username"] != users[0].UUID || clients[0]["password"] != users[0].UUID {
		t.Fatalf("clients: %#v", clients)
	}
	if clients[0]["email"] != "user@7" {
		t.Fatalf("email: %v", clients[0]["email"])
	}
	ss := in["streamSettings"].(M)
	if ss["network"] != "tcp" {
		t.Fatalf("network: %v", ss["network"])
	}
	if ss["security"] != "tls" {
		t.Fatalf("security: %v", ss["security"])
	}
	tlsSettings := ss["tlsSettings"].(M)
	if tlsSettings["serverName"] != "vpn.example.com" {
		t.Fatalf("serverName: %v", tlsSettings["serverName"])
	}
	alpn, ok := tlsSettings["alpn"].([]string)
	if !ok || len(alpn) == 0 || alpn[0] != "h2" {
		t.Fatalf("alpn: %v", tlsSettings["alpn"])
	}
}

func TestNormalizeRealityKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	std := base64.StdEncoding.EncodeToString(raw)    // may contain +/ and =
	url := base64.RawURLEncoding.EncodeToString(raw) // expected form
	urlPad := base64.URLEncoding.EncodeToString(raw) // URL alphabet + padding

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"already raw url", url, url},
		{"standard base64", std, url},
		{"url with padding", urlPad, url},
		{"empty", "", ""},
		{"passthrough garbage", "not-a-key", "not-a-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeRealityKey(tc.input)
			if got != tc.want {
				t.Fatalf("normalizeRealityKey(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestBuildRealitySettings_NormalizesPrivateKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(255 - i)
	}
	std := base64.StdEncoding.EncodeToString(raw)
	want := base64.RawURLEncoding.EncodeToString(raw)

	nc := &model.NodeSpec{
		TLSSettings: map[string]interface{}{
			"private_key": std,
			"server_name": "www.example.com",
			"short_id":    "abcd",
		},
	}
	settings := buildRealitySettings(nc)
	if got := settings["privateKey"]; got != want {
		t.Fatalf("privateKey = %q, want %q", got, want)
	}
}

func TestBuildRealitySettings_ECH(t *testing.T) {
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: rawBytes}))
	expected := base64.StdEncoding.EncodeToString(rawBytes)

	tests := []struct {
		name    string
		ech     interface{}
		wantECH string
	}{
		{
			name:    "enabled with key",
			ech:     map[string]interface{}{"enabled": true, "key": pemStr},
			wantECH: expected,
		},
		{
			name:    "disabled",
			ech:     map[string]interface{}{"enabled": false, "key": pemStr},
			wantECH: "",
		},
		{
			name:    "absent",
			ech:     nil,
			wantECH: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tls := map[string]interface{}{
				"private_key": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				"server_name": "www.example.com",
			}
			if tt.ech != nil {
				tls["ech"] = tt.ech
			}
			settings := buildRealitySettings(&model.NodeSpec{TLSSettings: tls})
			got, _ := settings["echServerKeys"].(string)
			if got != tt.wantECH {
				t.Fatalf("echServerKeys = %q, want %q", got, tt.wantECH)
			}
		})
	}
}

func TestBuildHysteria_RealmSettings(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "user-uuid-1"}}
	tc := kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}

	// Ordinary Hy2: no realm keys in hysteriaSettings.
	plain := &model.NodeSpec{
		Protocol:   "hysteria",
		Version:    2,
		ServerPort: 443,
		UpMbps:     100,
		DownMbps:   200,
	}
	in := buildInbound(plain, users, tc)
	if in == nil {
		t.Fatal("expected hysteria inbound")
	}
	if in["port"] != 443 {
		t.Fatalf("plain hy2 port: got %v want 443", in["port"])
	}
	ss := in["streamSettings"].(M)
	hy := ss["hysteriaSettings"].(M)
	if _, ok := hy["realm"]; ok {
		t.Fatalf("plain hy2 should not set realm: %#v", hy)
	}
	if _, ok := hy["realmInsecure"]; ok {
		t.Fatalf("plain hy2 should not set realmInsecure: %#v", hy)
	}

	// Realms: URI + insecure flag written into hysteriaSettings.
	realmURI := "realm://tok@rendezvous.example/my-node"
	withRealm := &model.NodeSpec{
		Protocol:      "hysteria",
		Version:       2,
		ServerPort:    443,
		Realm:         realmURI,
		RealmInsecure: true,
	}
	in = buildInbound(withRealm, users, tc)
	if in == nil {
		t.Fatal("expected hysteria realm inbound")
	}
	ss = in["streamSettings"].(M)
	hy = ss["hysteriaSettings"].(M)
	if hy["realm"] != realmURI {
		t.Fatalf("realm: got %v want %s", hy["realm"], realmURI)
	}
	if hy["realmInsecure"] != true {
		t.Fatalf("realmInsecure: got %v", hy["realmInsecure"])
	}
	clients := in["settings"].(M)["clients"].([]M)
	if len(clients) != 1 || clients[0]["auth"] != "user-uuid-1" {
		t.Fatalf("clients auth: %#v", clients)
	}
}

func TestBuildHysteria_ListenPorts(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "user-uuid-1"}}
	tc := kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}

	// Multi-port hop range becomes inbound port string for Xray PortList.
	hop := &model.NodeSpec{
		Protocol:    "hysteria",
		Version:     2,
		ServerPort:  443,
		ListenPorts: "10000-10010",
	}
	in := buildInbound(hop, users, tc)
	if in == nil {
		t.Fatal("expected hysteria inbound")
	}
	if got := in["port"]; got != "10000-10010" {
		t.Fatalf("hop listen port: got %v want 10000-10010", got)
	}

	// Realms mode ignores listen_ports (single punched path).
	realmURI := "realm://tok@rendezvous.example/my-node"
	realm := &model.NodeSpec{
		Protocol:    "hysteria",
		Version:     2,
		ServerPort:  443,
		ListenPorts: "10000-10010",
		Realm:       realmURI,
	}
	in = buildInbound(realm, users, tc)
	if in == nil {
		t.Fatal("expected hysteria realm inbound")
	}
	if got := in["port"]; got != 443 {
		t.Fatalf("realm should keep server_port, got %v", got)
	}

	// Non-hysteria protocol ignores ListenPorts.
	vmess := &model.NodeSpec{
		Protocol:    "vmess",
		ServerPort:  10086,
		ListenPorts: "10000-10010",
	}
	in = buildInbound(vmess, users, tc)
	if in == nil {
		t.Fatal("expected vmess inbound")
	}
	if got := in["port"]; got != 10086 {
		t.Fatalf("vmess should ignore listen_ports, got %v", got)
	}
}

func TestBuildMasqueInbound(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:                 "masque",
		ServerPort:               443,
		MasqueAddresses:          []string{"10.99.0.1/24"},
		MasqueAdvertiseRoutes:    []string{"0.0.0.0/0"},
		MasquePath:               "/.well-known/masque/ip/",
		MasqueMTU:                1280,
		MasqueServerName:         "vpn.example.com",
		MasqueEndpointPrivateKey: "test-endpoint-key-pem",
	}
	// UUID slot carries the base64 device public key (dual-mode credential).
	users := []model.UserSpec{{ID: 9, UUID: "ZGV2aWNlLXB1YmtleQ=="}}
	tc := kernel.TLSCert{}
	in := buildInbound(nc, users, tc)
	if in == nil {
		t.Fatal("expected masque inbound")
	}
	if in["protocol"] != "masque" {
		t.Fatalf("protocol: %v", in["protocol"])
	}
	settings := in["settings"].(M)
	clients := settings["clients"].([]M)
	if len(clients) != 1 || clients[0]["username"] != users[0].UUID || clients[0]["password"] != users[0].UUID {
		t.Fatalf("clients: %#v", clients)
	}
	if clients[0]["email"] != "user@9" {
		t.Fatalf("email: %v", clients[0]["email"])
	}
	addrs, ok := settings["addresses"].([]string)
	if !ok || len(addrs) != 1 || addrs[0] != "10.99.0.1/24" {
		t.Fatalf("addresses: %v", settings["addresses"])
	}
	ss := in["streamSettings"].(M)
	if ss["network"] != "masque" {
		t.Fatalf("network: %v", ss["network"])
	}
	ms, ok := ss["masqueSettings"].(M)
	if !ok {
		t.Fatalf("masqueSettings missing: %v", ss)
	}
	if ms["path"] != "/.well-known/masque/ip/" {
		t.Fatalf("path: %v", ms["path"])
	}
	if ms["endpoint_key"] != "test-endpoint-key-pem" {
		t.Fatalf("endpoint_key not passed through: %v", ms)
	}
	if _, hasCert := ms["certificate"]; hasCert {
		t.Fatalf("cert_config cert must not be inlined for masque: %v", ms)
	}
}

// vless+ws+tls behind Cloudflare (cert_mode=none, no cert material on the
// node): the origin must stay plaintext so the proxy's plain-WS origin pull
// succeeds. Setting security=tls with an empty certificates list breaks every
// handshake. Mirrors wyx2685/v2node (cert_mode none/"" skips TLS entirely).
func TestBuildVLESS_WS_TLS_NoCert_PlaintextFallback(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 8080,
		Network:    "ws",
		TLS:        1,
		NetworkSettings: map[string]interface{}{
			"path": "/ws",
			"headers": map[string]interface{}{
				"Host": "cdn.example.com",
			},
		},
	})
	in := buildInbound(nc, testUsers, kernel.TLSCert{})
	if in == nil {
		t.Fatal("expected vless inbound")
	}
	ss := in["streamSettings"].(M)
	if sec, ok := ss["security"]; ok && sec != "" && sec != "none" {
		t.Fatalf("security must be absent/plaintext without cert, got: %v", sec)
	}
	if _, ok := ss["tlsSettings"]; ok {
		t.Fatalf("tlsSettings must be absent without cert: %v", ss)
	}
	ws, ok := ss["wsSettings"].(M)
	if !ok {
		t.Fatalf("wsSettings missing: %v", ss)
	}
	if ws["path"] != "/ws" {
		t.Fatalf("ws path lost in fallback: %v", ws)
	}
}

func TestBuildVLESS_WS_TLS_WithCert_EnablesTLS(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Network:    "ws",
		TLS:        1,
		ServerName: "cdn.example.com",
		NetworkSettings: map[string]interface{}{
			"path": "/ws",
			"headers": map[string]interface{}{
				"Host": "cdn.example.com",
			},
		},
	})
	tc := kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")}
	in := buildInbound(nc, testUsers, tc)
	if in == nil {
		t.Fatal("expected vless inbound")
	}
	ss := in["streamSettings"].(M)
	if ss["security"] != "tls" {
		t.Fatalf("security: %v", ss["security"])
	}
	tlsSettings, ok := ss["tlsSettings"].(M)
	if !ok {
		t.Fatalf("tlsSettings missing: %v", ss)
	}
	certs, ok := tlsSettings["certificates"].([]M)
	if !ok || len(certs) != 1 {
		t.Fatalf("certificates: %v", tlsSettings["certificates"])
	}
}

func TestResolveTCPFastOpen(t *testing.T) {
	for _, tt := range []struct {
		mode string
		want bool
	}{
		{mode: "off", want: false},
		{mode: "false", want: false},
		{mode: "disable", want: false},
		{mode: "on", want: true},
		{mode: "true", want: true},
	} {
		if got := resolveTCPFastOpen(tt.mode); got != tt.want {
			t.Fatalf("resolveTCPFastOpen(%q) = %v, want %v", tt.mode, got, tt.want)
		}
	}
}

func TestBuildConfig_TCPFastOpenWiring(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443, Network: "tcp"})

	forcedOn := buildConfig(config.KernelConfig{TCPFastOpen: "on"}, nc, testUsers, kernel.TLSCert{})
	onInbound := forcedOn["inbounds"].([]M)[0]
	onSockopt, ok := onInbound["streamSettings"].(M)["sockopt"].(M)
	if !ok || onSockopt["tcpFastOpen"] != true {
		t.Fatalf("forced-on TCP inbound missing tcpFastOpen: %v", onInbound["streamSettings"])
	}

	forcedOff := buildConfig(config.KernelConfig{TCPFastOpen: "off"}, nc, testUsers, kernel.TLSCert{})
	offInbound := forcedOff["inbounds"].([]M)[0]
	if so, ok := offInbound["streamSettings"].(M)["sockopt"].(M); ok {
		if _, exists := so["tcpFastOpen"]; exists {
			t.Fatalf("forced-off TCP inbound still has tcpFastOpen: %v", so)
		}
	}
}

func TestApplyTCPFastOpen(t *testing.T) {
	// TCP-based inbound: TFO added, existing sockopt preserved.
	tcpInbound := M{"streamSettings": M{
		"network": "tcp",
		"sockopt": M{"acceptProxyProtocol": true},
	}}
	applyTCPFastOpen(tcpInbound, true)
	so := tcpInbound["streamSettings"].(M)["sockopt"].(M)
	if so["tcpFastOpen"] != true {
		t.Fatalf("tcpFastOpen = %v, want true", so["tcpFastOpen"])
	}
	if so["acceptProxyProtocol"] != true {
		t.Fatalf("acceptProxyProtocol was dropped: %v", so)
	}

	// QUIC-based inbound: untouched.
	quicInbound := M{"streamSettings": M{"network": "hysteria"}}
	applyTCPFastOpen(quicInbound, true)
	if _, ok := quicInbound["streamSettings"].(M)["sockopt"]; ok {
		t.Fatal("hysteria must not get TCP sockopt")
	}

	// Explicitly disabled: no sockopt created.
	offInbound := M{"streamSettings": M{"network": "ws"}}
	applyTCPFastOpen(offInbound, false)
	if _, ok := offInbound["streamSettings"].(M)["sockopt"]; ok {
		t.Fatal("disabled TFO must not add sockopt")
	}
}

func TestNormalizeOutboundSettings_VNext(t *testing.T) {
	settings := map[string]any{
		"vnext": []any{
			map[string]any{
				"address": "example.com",
				"port":    float64(443),
				"users": []any{
					map[string]any{"id": "uuid-1", "flow": "xtls-rprx-vision", "encryption": "none"},
				},
			},
		},
	}
	got := normalizeOutboundSettings(settings)
	if got["address"] != "example.com" || got["id"] != "uuid-1" {
		t.Fatalf("vnext not flattened: %#v", got)
	}
	if got["flow"] != "xtls-rprx-vision" || got["encryption"] != "none" {
		t.Fatalf("user fields not lifted: %#v", got)
	}
	if _, ok := got["vnext"]; ok {
		t.Fatal("legacy vnext key must be removed")
	}
	if _, ok := got["users"]; ok {
		t.Fatal("endpoint users array must not be copied into flat settings")
	}
	if _, ok := settings["vnext"]; !ok {
		t.Fatal("input settings must not be mutated")
	}
}

func TestNormalizeOutboundSettings_Servers(t *testing.T) {
	settings := map[string]any{
		"servers": []map[string]any{
			{"address": "1.2.3.4", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "pw"},
		},
	}
	got := normalizeOutboundSettings(settings)
	if got["address"] != "1.2.3.4" || got["method"] != "2022-blake3-aes-128-gcm" || got["password"] != "pw" {
		t.Fatalf("servers not flattened: %#v", got)
	}
	if _, ok := got["servers"]; ok {
		t.Fatal("legacy servers key must be removed")
	}
}

func TestNormalizeOutboundSettings_FlatWins(t *testing.T) {
	settings := map[string]any{
		"address": "flat.example",
		"vnext": []any{
			map[string]any{"address": "nested.example", "users": []any{map[string]any{"id": "nested-id"}}},
		},
	}
	got := normalizeOutboundSettings(settings)
	if got["address"] != "flat.example" {
		t.Fatalf("flat address must win over nested: %v", got["address"])
	}
	if got["id"] != "nested-id" {
		t.Fatalf("missing nested user fields: %#v", got)
	}
}

func TestOutboundConfigToXray_MuxPlacement(t *testing.T) {
	settings := map[string]any{
		"address":   "example.com",
		"multiplex": map[string]any{"enabled": true, "concurrency": 8},
	}
	got := outboundConfigToXray(model.OutboundConfig{Tag: "proxy", Protocol: "vless", Settings: settings})
	flat := got["settings"].(map[string]any)
	if muxInSettings {
		if _, ok := got["mux"]; ok {
			t.Fatal("legacy top-level mux must not be emitted for the new kernel")
		}
		if _, ok := flat["multiplex"]; !ok {
			t.Fatal("settings.multiplex must be kept for the new kernel")
		}
	} else {
		if _, ok := got["mux"]; !ok {
			t.Fatal("legacy kernel needs top-level mux")
		}
		if _, ok := flat["multiplex"]; ok {
			t.Fatal("settings.multiplex must be moved out for the legacy kernel")
		}
	}
}

func TestBuildConfig_StaticOutboundNormalized(t *testing.T) {
	kcfg := testKernelCfg
	kcfg.CustomOutbound = []map[string]any{
		{
			"tag":      "legacy",
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{"address": "static.example", "port": 443, "users": []any{map[string]any{"id": "static-id", "encryption": "none"}}},
				},
			},
		},
	}
	nc := &panel.NodeConfig{Protocol: "vmess", ServerPort: 10086}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	var found M
	for _, ob := range cfg["outbounds"].([]M) {
		if ob["tag"] == "legacy" {
			found = ob
			break
		}
	}
	if found == nil {
		t.Fatal("static outbound missing")
	}
	s := found["settings"].(map[string]any)
	if s["address"] != "static.example" || s["id"] != "static-id" {
		t.Fatalf("static outbound settings not normalized: %#v", s)
	}
}

func TestOutboundConfigToXray_PanelJSON(t *testing.T) {
	// The panel stores custom_outbounds verbatim from the admin JSON textarea.
	// Both the UI's flat example and the legacy nested form must be accepted.
	cases := []struct {
		name     string
		raw      string
		wantAddr string
		wantID   string
	}{
		{
			name:     "flat (admin placeholder style)",
			raw:      `{"tag":"flat","protocol":"vless","settings":{"address":"flat.example","port":443,"id":"flat-id","encryption":"none"}}`,
			wantAddr: "flat.example",
			wantID:   "flat-id",
		},
		{
			name:     "legacy nested vnext",
			raw:      `{"tag":"legacy","protocol":"vless","settings":{"vnext":[{"address":"nested.example","port":443,"users":[{"id":"nested-id","encryption":"none"}]}]},"proxy_tag":"direct"}`,
			wantAddr: "nested.example",
			wantID:   "nested-id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var pc panel.OutboundConfig
			if err := json.Unmarshal([]byte(tc.raw), &pc); err != nil {
				t.Fatal(err)
			}
			oc := model.OutboundConfig{
				Tag:      pc.Tag,
				Protocol: pc.Protocol,
				Settings: pc.Settings,
				ProxyTag: pc.ProxyTag,
			}
			got := outboundConfigToXray(oc)
			s, ok := got["settings"].(map[string]any)
			if !ok {
				t.Fatalf("settings missing: %#v", got)
			}
			if s["address"] != tc.wantAddr || s["id"] != tc.wantID {
				t.Fatalf("settings = %#v, want address=%s id=%s", s, tc.wantAddr, tc.wantID)
			}
			if _, exists := s["vnext"]; exists {
				t.Fatal("legacy vnext key survived normalization")
			}
			if tc.name == "legacy nested vnext" {
				ps, ok := got["proxySettings"].(M)
				if !ok || ps["tag"] != "direct" {
					t.Fatalf("proxySettings lost: %#v", got["proxySettings"])
				}
			}
		})
	}
}

func TestBuildConfig_AnyTLSKeepAlive(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{
		Protocol:            "anytls",
		ServerPort:          65520,
		AcceptProxyProtocol: true,
	})
	cfg := buildConfig(config.KernelConfig{TCPFastOpen: "off"}, nc, testUsers, kernel.TLSCert{})
	inbound := cfg["inbounds"].([]M)[0]
	ss, ok := inbound["streamSettings"].(M)
	if !ok {
		t.Fatalf("streamSettings missing: %v", inbound)
	}
	sockopt, ok := ss["sockopt"].(M)
	if !ok {
		t.Fatalf("sockopt missing: %v", ss)
	}
	if sockopt["tcpKeepAliveIdle"] != 60 || sockopt["tcpKeepAliveInterval"] != 15 {
		t.Fatalf("anytls keepalive defaults missing: %v", sockopt)
	}
	if sockopt["acceptProxyProtocol"] != true {
		t.Fatalf("acceptProxyProtocol was dropped: %v", sockopt)
	}
}

func TestEnsureAnyTLSKeepAlivePreservesExplicitValues(t *testing.T) {
	base := M{"streamSettings": M{"sockopt": M{
		"tcpKeepAliveIdle":     120,
		"tcpKeepAliveInterval": 30,
	}}}
	ensureAnyTLSKeepAlive(base)
	sockopt := base["streamSettings"].(M)["sockopt"].(M)
	if sockopt["tcpKeepAliveIdle"] != 120 || sockopt["tcpKeepAliveInterval"] != 30 {
		t.Fatalf("explicit keepalive values overwritten: %v", sockopt)
	}
}
