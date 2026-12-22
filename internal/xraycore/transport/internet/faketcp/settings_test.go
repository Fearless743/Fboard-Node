package faketcp

import (
	"testing"
	"time"
)

func TestParseSettingsJSON(t *testing.T) {
	raw := `{
		"psk": "secret-key",
		"cipher": "aes-128-gcm",
		"verify_checksum": true,
		"keepalive_interval": "15s",
		"session_timeout": "60s",
		"stripe_conns": "auto",
		"auto_firewall": false,
		"tls": {
			"enabled": true,
			"sni": "www.microsoft.com",
			"server_names": ["www.microsoft.com"],
			"alpn": ["h2", "http/1.1"],
			"fingerprint": "chrome"
		},
		"kcp": {
			"mode": "brutal",
			"mtu": 1300,
			"sndwnd": 4096,
			"rcvwnd": 4096,
			"data_shards": 10,
			"parity_shards": 3,
			"auto_fec": true,
			"bandwidth_mbps": 200,
			"max_bandwidth_mbps": 1000,
			"brutal_max_loss": 0.4,
			"brutal_burst_kb": 32
		}
	}`
	cfg, err := parseSettings(&Config{SettingsJson: raw})
	if err != nil {
		t.Fatalf("parseSettings: %v", err)
	}
	cfg.Mode = "server"
	cfg.ListenAddr = "[::]:443"
	cfg.ApplyDefaults()
	if err := cfg.Validate("server"); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.PSK != "secret-key" || cfg.Cipher != "aes-128-gcm" {
		t.Fatalf("unexpected psk/cipher: %+v", cfg)
	}
	if cfg.KeepaliveInterval != 15*time.Second || cfg.SessionTimeout != 60*time.Second {
		t.Fatalf("durations not parsed: %v %v", cfg.KeepaliveInterval, cfg.SessionTimeout)
	}
	if !cfg.AutoStripeEnabled() {
		t.Fatal("stripe_conns auto not parsed")
	}
	if cfg.AutoFirewallEnabled() {
		t.Fatal("auto_firewall=false not honored")
	}
	if !cfg.TLS.Enabled || cfg.TLS.SNI != "www.microsoft.com" {
		t.Fatalf("tls settings not parsed: %+v", cfg.TLS)
	}
	if cfg.KCP.Mode != "brutal" || cfg.KCP.MTU != 1300 || cfg.KCP.DataShards != 10 || cfg.KCP.ParityShards != 3 {
		t.Fatalf("kcp settings not parsed: %+v", cfg.KCP)
	}
	if cfg.KCP.BandwidthMbps != 200 || cfg.KCP.MaxBandwidthMbps != 1000 {
		t.Fatalf("bandwidth settings not parsed: %+v", cfg.KCP)
	}
}

func TestParseSettingsClientSkipsInboundCheck(t *testing.T) {
	raw := `{"psk":"k","server_addr":"1.2.3.4:443","socks5":{"listen":"127.0.0.1:1080"}}`
	cfg, err := parseSettings(&Config{SettingsJson: raw})
	if err != nil {
		t.Fatalf("parseSettings: %v", err)
	}
	cfg.Mode = "client"
	cfg.SOCKS5.Listen = ""
	cfg.ApplyDefaults()
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("client validation should not require local inbounds: %v", err)
	}
}
