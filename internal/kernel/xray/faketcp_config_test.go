package xray

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/panel"
	"github.com/fearless743/fboard-node/internal/xraycore/infra/conf/serial"
)

func TestBuildConfig_FakeTCPTransport(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ListenIP:   "0.0.0.0",
		ServerPort: 40443,
		Network:    "faketcp",
		NetworkSettings: map[string]any{
			"psk":    "test-psk",
			"cipher": "aes-128-gcm",
			"tls": map[string]any{
				"enabled":      true,
				"server_names": []any{"www.microsoft.com"},
			},
			"kcp": map[string]any{
				"mode": "fast2",
				"mtu":  1350,
			},
			"auto_firewall": false,
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	inbounds := cfg["inbounds"].([]M)
	if len(inbounds) != 1 {
		t.Fatalf("expected 1 inbound, got %d", len(inbounds))
	}
	ss := inbounds[0]["streamSettings"].(M)
	if ss["network"] != "faketcp" {
		t.Fatalf("network = %v, want faketcp", ss["network"])
	}
	ft, ok := ss["faketcpSettings"].(M)
	if !ok || ft["psk"] != "test-psk" {
		t.Fatalf("faketcpSettings not built: %#v", ss["faketcpSettings"])
	}
	if _, hasSecurity := ss["security"]; hasSecurity {
		t.Fatalf("faketcp must not stack xray TLS/REALITY: %#v", ss["security"])
	}

	// Ensure the full JSON config is accepted by xray-core's config loader.
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray LoadJSONConfig rejected faketcp config: %v", err)
	}
}

func TestBuildConfig_FakeTCPIgnoresNodeTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Network:    "faketcp",
		TLS:        1,
		NetworkSettings: map[string]any{
			"psk": "test-psk",
		},
	}
	cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	ss := cfg["inbounds"].([]M)[0]["streamSettings"].(M)
	if _, hasSecurity := ss["security"]; hasSecurity {
		t.Fatalf("expected node TLS to be skipped for faketcp, got %v", ss["security"])
	}
	if _, ok := ss["tlsSettings"]; ok {
		t.Fatalf("expected no tlsSettings for faketcp")
	}
}
