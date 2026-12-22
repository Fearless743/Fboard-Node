package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultCipher            = "auto"
	DefaultKCPMode           = "fast2"
	DefaultKCPMTU            = 1350
	MinKCPMTU                = 256
	MaxPlaintextMTU          = 1435
	MaxPlaintextMTUV6        = 1415
	TLSExtraOverhead         = 4 // TLS 1.3 Record (5B) vs native FrameType (1B)
	FECHeaderOverhead        = 8
	DefaultTLSSNI            = "www.microsoft.com"
	DefaultTLSFingerprint    = "chrome"
	DefaultSndWnd            = 2048
	DefaultRcvWnd            = 2048
	DefaultBrutalMaxLoss     = 0.50
	DefaultBrutalBurstKB     = 48
	DefaultConnNum           = 1
	DefaultKeepaliveInterval = 20 * time.Second
	DefaultSessionTimeout    = 90 * time.Second
	DefaultPendingLimit      = 4096
	DefaultPendingTimeout    = 5 * time.Second
	DefaultSOCKS5Listen      = "127.0.0.1:1080"
)

// StripeConnsSetting accepts either "auto"/"" (0, automatic loss-adaptive
// striping across 1..3 pipes) or an explicit integer pipe count (0..8).
type StripeConnsSetting int

func (s *StripeConnsSetting) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		*s = 0
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
		*s = 0
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
		txt := strings.TrimSpace(strings.ToLower(value.Value))
		if txt == "" || txt == "auto" {
			*s = 0
			return nil
		}
		n, err := strconv.Atoi(txt)
		if err != nil {
			return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
		}
		*s = StripeConnsSetting(n)
		return nil
	}
	var n int
	if err := value.Decode(&n); err != nil {
		return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
	}
	*s = StripeConnsSetting(n)
	return nil
}

func (s StripeConnsSetting) MarshalYAML() (any, error) {
	if s == 0 {
		return "auto", nil
	}
	return int(s), nil
}

type Config struct {
	// SkipInboundCheck skips the client-side local inbound (socks5/http/vless/forward)
	// requirement when this package is embedded as a pure transport layer.
	SkipInboundCheck  bool                `yaml:"-"`
	Name              string              `yaml:"name"`
	Mode              string              `yaml:"mode"`
	PSK               string              `yaml:"psk"`
	Cipher            string              `yaml:"cipher"`
	Interface         string              `yaml:"interface"`
	LocalIP           string              `yaml:"local_ip"`
	GatewayMAC        string              `yaml:"gateway_mac"`
	ServerAddr        string              `yaml:"server_addr"`
	ListenAddr        string              `yaml:"listen_addr"`
	VerifyChecksum    *bool               `yaml:"verify_checksum"`
	KeepaliveInterval time.Duration       `yaml:"keepalive_interval"`
	SessionTimeout    time.Duration       `yaml:"session_timeout"`
	PendingLimit      int                 `yaml:"pending_limit"`
	PendingTimeout    time.Duration       `yaml:"pending_timeout"`
	ConnNum           int                 `yaml:"conn_num"`
	StripeConns       StripeConnsSetting  `yaml:"stripe_conns,omitempty"`
	TLS               TLSConfig           `yaml:"tls"`
	KCP               KCPConfig           `yaml:"kcp"`
	SOCKS5            SOCKS5Config        `yaml:"socks5"`
	HTTP              HTTPConfig          `yaml:"http"`
	VLESS             VLESSConfig         `yaml:"vless"`
	Forward           ForwardConfig       `yaml:"forward"`
	ClashProvider     ClashProviderConfig `yaml:"clash_provider"`
	Endpoints         []EndpointConfig    `yaml:"endpoints"`
	// AutoFirewall installs OS RST-suppression rules while the transport runs.
	AutoFirewall    *bool  `yaml:"auto_firewall,omitempty"`
	FirewallBackend string `yaml:"firewall_backend,omitempty"`
}

type TLSConfig struct {
	Enabled      bool     `yaml:"enabled"`
	SNI          string   `yaml:"sni"`
	ServerNames  []string `yaml:"server_names"`
	ALPN         []string `yaml:"alpn"`
	Fingerprint  string   `yaml:"fingerprint"`
	FallbackAddr string   `yaml:"fallback_addr,omitempty"`
}

type KCPConfig struct {
	Mode             string  `yaml:"mode"`
	MTU              int     `yaml:"mtu"`
	SndWnd           int     `yaml:"sndwnd"`
	RcvWnd           int     `yaml:"rcvwnd"`
	DataShards       int     `yaml:"data_shards"`
	ParityShards     int     `yaml:"parity_shards"`
	AutoFEC          *bool   `yaml:"auto_fec,omitempty"`        // default true when FEC enabled: adaptively scale 0% <-> 10/3 <-> 20/8 <-> 20/12
	FECMemoryPath    string  `yaml:"fec_memory_path,omitempty"` // optional client FEC memory JSON path ("none" disables persistence)
	AutoTune         *bool   `yaml:"auto_tune,omitempty"`       // default true in brutal mode: hybrid BBR/Brutal auto-tuning for clean & lossy links
	Interval         int     `yaml:"interval,omitempty"`
	Resend           *int    `yaml:"resend,omitempty"`
	NoDelay          *int    `yaml:"nodelay,omitempty"`
	NC               *int    `yaml:"nc,omitempty"`
	ACKNoDelay       *bool   `yaml:"ack_nodelay,omitempty"`
	BandwidthMbps    int     `yaml:"bandwidth_mbps,omitempty"`
	MaxBandwidthMbps int     `yaml:"max_bandwidth_mbps,omitempty"`
	BrutalMaxLoss    float64 `yaml:"brutal_max_loss,omitempty"`
	BrutalBurstKB    int     `yaml:"brutal_burst_kb,omitempty"`
}

// AutoFECEnabled returns true when FEC is configured and adaptive parity pruning
// is enabled (default true unless explicitly set to false).
func (k KCPConfig) AutoFECEnabled() bool {
	return k.DataShards > 0 && k.ParityShards > 0 && (k.AutoFEC == nil || *k.AutoFEC)
}

// DefaultBaseFECPct returns the configured base FEC overhead percentage (e.g. 30 for 10/3).
func (k KCPConfig) DefaultBaseFECPct() int {
	if k.DataShards <= 0 || k.ParityShards <= 0 {
		return 0
	}
	return (k.ParityShards*100 + k.DataShards - 1) / k.DataShards
}

// AutoTuneEnabled returns true when KCP mode is brutal and automatic regime
// tuning (probing, anti-policer knee lock, dynamic BDP window & RTO margin) is enabled.
func (k KCPConfig) AutoTuneEnabled() bool {
	return k.Mode == "brutal" && (k.AutoTune == nil || *k.AutoTune)
}

func defaultBrutalWnd(k KCPConfig) int {
	if k.BandwidthMbps >= 600 || (k.BandwidthMbps == 0 && k.AutoTuneEnabled()) {
		return 8192
	}
	return 4096
}

type SOCKS5Config struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type HTTPConfig struct {
	Listen   string `yaml:"listen"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type VLESSConfig struct {
	Listen string `yaml:"listen"`
	UUID   string `yaml:"uuid"`
}

type ForwardConfig struct {
	Listen string `yaml:"listen"`
	Target string `yaml:"target"`
}

type ClashProviderConfig struct {
	Listen     string `yaml:"listen"`
	PublicHost string `yaml:"public_host"`
}

type EndpointConfig struct {
	Name        string              `yaml:"name"`
	ServerAddr  string              `yaml:"server_addr"`
	PSK         string              `yaml:"psk"`
	Cipher      string              `yaml:"cipher"`
	ConnNum     int                 `yaml:"conn_num"`
	StripeConns *StripeConnsSetting `yaml:"stripe_conns,omitempty"`
	TLS         *TLSConfig          `yaml:"tls"`
	KCP         *KCPConfig          `yaml:"kcp"`
	SOCKS5      *SOCKS5Config       `yaml:"socks5"`
	HTTP        *HTTPConfig         `yaml:"http"`
	VLESS       *VLESSConfig        `yaml:"vless"`
	Forward     *ForwardConfig      `yaml:"forward"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	cfg.applyDefaults()
	return &cfg, nil
}

// ApplyDefaults fills in default values for unset fields.
func (c *Config) ApplyDefaults() { c.applyDefaults() }

func (c *Config) applyDefaults() {
	c.Cipher = strings.ToLower(strings.TrimSpace(c.Cipher))
	if c.Cipher == "" {
		c.Cipher = DefaultCipher
	}
	if c.VerifyChecksum == nil {
		v := true
		c.VerifyChecksum = &v
	}
	if c.KeepaliveInterval == 0 {
		c.KeepaliveInterval = DefaultKeepaliveInterval
	}
	if c.SessionTimeout == 0 {
		c.SessionTimeout = DefaultSessionTimeout
	}
	if c.PendingLimit == 0 {
		c.PendingLimit = DefaultPendingLimit
	}
	if c.PendingTimeout == 0 {
		c.PendingTimeout = DefaultPendingTimeout
	}
	if c.StripeConns > 1 && c.ConnNum < int(c.StripeConns) {
		c.ConnNum = int(c.StripeConns)
	}
	if c.ConnNum == 0 {
		c.ConnNum = DefaultConnNum
	}
	if c.KCP.Mode == "" {
		c.KCP.Mode = DefaultKCPMode
	}
	// When auto_fec is explicitly enabled without fixed shards, default to 10/3 base
	// (which dynamically scales across 0% <-> 10/3 <-> 20/8 <-> 20/12).
	if c.KCP.DataShards == 0 && c.KCP.ParityShards == 0 && c.KCP.AutoFEC != nil && *c.KCP.AutoFEC {
		c.KCP.DataShards = 10
		c.KCP.ParityShards = 3
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = DefaultKCPMTU
	}
	if c.KCP.SndWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.SndWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.SndWnd = DefaultSndWnd
		}
	}
	if c.KCP.RcvWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.RcvWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.RcvWnd = DefaultRcvWnd
		}
	}
	if c.KCP.BrutalMaxLoss == 0 {
		c.KCP.BrutalMaxLoss = DefaultBrutalMaxLoss
	}
	if c.KCP.BrutalBurstKB == 0 {
		c.KCP.BrutalBurstKB = DefaultBrutalBurstKB
	}
	// Only default SOCKS5 listen in single-endpoint mode when no other inbound is specified.
	if len(c.Endpoints) == 0 && c.SOCKS5.Listen == "" && c.HTTP.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
		c.SOCKS5.Listen = DefaultSOCKS5Listen
	}
	if c.TLS.SNI == "" {
		c.TLS.SNI = DefaultTLSSNI
	}
	if c.TLS.Fingerprint == "" {
		c.TLS.Fingerprint = DefaultTLSFingerprint
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h2", "http/1.1"}
	}
}

func (c *Config) AutoStripeEnabled() bool {
	return c.StripeConns == 0
}

// AutoFirewallEnabled returns true unless auto_firewall is explicitly false.
func (c *Config) AutoFirewallEnabled() bool {
	if c.AutoFirewall == nil {
		return true
	}
	return *c.AutoFirewall
}

// ResolvedFirewallBackend returns the configured firewall backend or "auto".
func (c *Config) ResolvedFirewallBackend() string {
	if strings.TrimSpace(c.FirewallBackend) == "" {
		return "auto"
	}
	return strings.TrimSpace(c.FirewallBackend)
}

func (c *Config) VerifyChecksumEnabled() bool {
	if c.VerifyChecksum == nil {
		return true
	}
	return *c.VerifyChecksum
}

// ResolvedEndpoints expands multi-endpoint client configurations into fully
// populated per-endpoint Config instances inheriting top-level defaults.
// For single-endpoint configs, it returns a slice containing a copy of c.
func (c *Config) ResolvedEndpoints() []*Config {
	if len(c.Endpoints) == 0 {
		cp := *c
		if cp.Name == "" {
			cp.Name = "kcp-over-tcp"
		}
		return []*Config{&cp}
	}

	out := make([]*Config, 0, len(c.Endpoints))
	for i, ep := range c.Endpoints {
		ec := *c
		ec.Endpoints = nil
		ec.SOCKS5 = SOCKS5Config{}
		ec.HTTP = HTTPConfig{}
		ec.VLESS = VLESSConfig{}
		ec.Forward = ForwardConfig{}
		ec.Name = ep.Name
		if ec.Name == "" {
			ec.Name = fmt.Sprintf("endpoint-%d", i+1)
		}
		ec.ServerAddr = ep.ServerAddr
		if ep.PSK != "" {
			ec.PSK = ep.PSK
		}
		if ep.Cipher != "" {
			ec.Cipher = strings.ToLower(strings.TrimSpace(ep.Cipher))
		}
		if ep.ConnNum > 0 {
			ec.ConnNum = ep.ConnNum
		}
		if ep.StripeConns != nil {
			ec.StripeConns = *ep.StripeConns
			if ec.StripeConns > 1 && ec.ConnNum < int(ec.StripeConns) {
				ec.ConnNum = int(ec.StripeConns)
			}
		}
		if ep.TLS != nil {
			t := *ep.TLS
			if t.SNI == "" {
				t.SNI = c.TLS.SNI
			}
			if t.Fingerprint == "" {
				t.Fingerprint = c.TLS.Fingerprint
			}
			if len(t.ALPN) == 0 {
				t.ALPN = append([]string(nil), c.TLS.ALPN...)
			}
			ec.TLS = t
		}
		if ep.KCP != nil {
			k := *ep.KCP
			overrodeRateOrMode := k.BandwidthMbps != 0 || k.Mode != "" || k.AutoTune != nil
			if k.Mode == "" {
				k.Mode = c.KCP.Mode
			}
			if k.MTU == 0 {
				k.MTU = c.KCP.MTU
			}
			if k.AutoTune == nil {
				k.AutoTune = c.KCP.AutoTune
			}
			if k.MaxBandwidthMbps == 0 {
				k.MaxBandwidthMbps = c.KCP.MaxBandwidthMbps
			}
			if k.BandwidthMbps == 0 {
				k.BandwidthMbps = c.KCP.BandwidthMbps
			}
			if k.SndWnd == 0 {
				if overrodeRateOrMode {
					if k.Mode == "brutal" {
						k.SndWnd = defaultBrutalWnd(k)
					} else {
						k.SndWnd = DefaultSndWnd
					}
				} else {
					k.SndWnd = c.KCP.SndWnd
				}
			}
			if k.RcvWnd == 0 {
				if overrodeRateOrMode {
					if k.Mode == "brutal" {
						k.RcvWnd = defaultBrutalWnd(k)
					} else {
						k.RcvWnd = DefaultRcvWnd
					}
				} else {
					k.RcvWnd = c.KCP.RcvWnd
				}
			}
			if k.Interval == 0 {
				k.Interval = c.KCP.Interval
			}
			if k.Resend == nil {
				k.Resend = c.KCP.Resend
			}
			if k.NoDelay == nil {
				k.NoDelay = c.KCP.NoDelay
			}
			if k.NC == nil {
				k.NC = c.KCP.NC
			}
			if k.AutoFEC == nil {
				k.AutoFEC = c.KCP.AutoFEC
			}
			if k.FECMemoryPath == "" {
				k.FECMemoryPath = c.KCP.FECMemoryPath
			}
			if k.DataShards == 0 && k.ParityShards == 0 && k.AutoFEC != nil && *k.AutoFEC {
				k.DataShards = 10
				k.ParityShards = 3
			}
			if k.ACKNoDelay == nil {
				k.ACKNoDelay = c.KCP.ACKNoDelay
			}
			if k.BrutalMaxLoss == 0 {
				k.BrutalMaxLoss = c.KCP.BrutalMaxLoss
			}
			if k.BrutalBurstKB == 0 {
				k.BrutalBurstKB = c.KCP.BrutalBurstKB
			}
			ec.KCP = k
		}
		if ep.SOCKS5 != nil {
			ec.SOCKS5 = *ep.SOCKS5
		}
		if ep.HTTP != nil {
			h := *ep.HTTP
			if h.Username == "" && h.Password == "" && c.HTTP.Username != "" {
				h.Username = c.HTTP.Username
				h.Password = c.HTTP.Password
			}
			ec.HTTP = h
		}
		if ep.VLESS != nil {
			ec.VLESS = *ep.VLESS
		}
		if ep.Forward != nil {
			ec.Forward = *ep.Forward
		}
		out = append(out, &ec)
	}
	return out
}

func (c *Config) Validate(mode string) error {
	if mode == "" {
		mode = c.Mode
	}
	if mode != "client" && mode != "server" {
		return fmt.Errorf("invalid mode %q: must be client or server", mode)
	}
	if c.ClashProvider.Listen != "" {
		if _, _, err := net.SplitHostPort(c.ClashProvider.Listen); err != nil {
			return fmt.Errorf("invalid clash_provider.listen %q: %w", c.ClashProvider.Listen, err)
		}
	}
	if mode == "client" && len(c.Endpoints) > 0 {
		seenListen := make(map[string]string)
		if c.ClashProvider.Listen != "" {
			seenListen[c.ClashProvider.Listen] = "clash_provider"
		}
		for _, ep := range c.ResolvedEndpoints() {
			if err := ep.validateSingle("client"); err != nil {
				return fmt.Errorf("endpoint %q: %w", ep.Name, err)
			}
			for _, addr := range []string{ep.SOCKS5.Listen, ep.HTTP.Listen, ep.VLESS.Listen, ep.Forward.Listen} {
				if addr == "" {
					continue
				}
				if prev, dup := seenListen[addr]; dup {
					return fmt.Errorf("duplicate inbound listen address %q shared by %q and %q", addr, prev, ep.Name)
				}
				seenListen[addr] = ep.Name
			}
		}
		return nil
	}
	return c.validateSingle(mode)
}

func (c *Config) validateSingle(mode string) error {
	if strings.TrimSpace(c.PSK) == "" {
		return errors.New("psk is required")
	}
	switch c.Cipher {
	case "auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305":
	default:
		return fmt.Errorf("unsupported cipher %q: must be auto, aes-128-gcm, aes-256-gcm, or chacha20-poly1305", c.Cipher)
	}
	switch c.KCP.Mode {
	case "fast", "fast2", "fast3", "normal", "brutal":
	default:
		return fmt.Errorf("unsupported kcp.mode %q: must be fast, fast2, fast3, normal, or brutal", c.KCP.Mode)
	}
	if c.StripeConns < 0 || c.StripeConns > 8 {
		return fmt.Errorf("stripe_conns %d out of range [0, 8]", c.StripeConns)
	}
	if c.KCP.Interval < 0 || c.KCP.Interval > 1000 {
		return fmt.Errorf("kcp.interval %d out of range [0, 1000]", c.KCP.Interval)
	}
	if c.KCP.BandwidthMbps < 0 || c.KCP.BandwidthMbps > 10000 {
		return fmt.Errorf("kcp.bandwidth_mbps %d out of range [0, 10000]", c.KCP.BandwidthMbps)
	}
	if c.KCP.MaxBandwidthMbps < 0 || c.KCP.MaxBandwidthMbps > 10000 {
		return fmt.Errorf("kcp.max_bandwidth_mbps %d out of range [0, 10000]", c.KCP.MaxBandwidthMbps)
	}
	if c.KCP.BrutalMaxLoss < 0 || c.KCP.BrutalMaxLoss > 0.80 {
		return fmt.Errorf("kcp.brutal_max_loss %.2f out of range [0, 0.80]", c.KCP.BrutalMaxLoss)
	}
	if c.KCP.BrutalBurstKB < 0 || c.KCP.BrutalBurstKB > 4096 {
		return fmt.Errorf("kcp.brutal_burst_kb %d out of range [0, 4096]", c.KCP.BrutalBurstKB)
	}
	if c.KCP.DataShards < 0 || c.KCP.ParityShards < 0 {
		return errors.New("kcp.data_shards and kcp.parity_shards must be >= 0")
	}
	if (c.KCP.DataShards == 0) != (c.KCP.ParityShards == 0) {
		return errors.New("kcp.data_shards and kcp.parity_shards must both be 0 or both > 0")
	}
	var tunnelIP netip.Addr
	if mode == "client" {
		ip, _, err := ParseIPHostPort(c.ServerAddr)
		if err != nil {
			return fmt.Errorf("invalid server_addr: %w", err)
		}
		tunnelIP = ip
	} else {
		ip, _, err := ParseIPHostPort(c.ListenAddr)
		if err != nil {
			return fmt.Errorf("invalid listen_addr: %w", err)
		}
		tunnelIP = ip
	}

	maxMTU := MaxPlaintextMTU
	if tunnelIP.Is6() {
		maxMTU = MaxPlaintextMTUV6
	}
	if c.TLS.Enabled {
		maxMTU -= TLSExtraOverhead
	}
	if c.KCP.DataShards > 0 {
		maxMTU -= FECHeaderOverhead
	}
	if c.KCP.MTU < MinKCPMTU || c.KCP.MTU > maxMTU {
		return fmt.Errorf("kcp.mtu %d out of range [%d, %d]", c.KCP.MTU, MinKCPMTU, maxMTU)
	}
	switch c.TLS.Fingerprint {
	case "chrome", "firefox", "safari":
	default:
		return fmt.Errorf("unsupported tls.fingerprint %q: must be chrome, firefox, or safari", c.TLS.Fingerprint)
	}
	if c.TLS.Enabled && mode == "client" {
		if len(c.TLS.SNI) == 0 || len(c.TLS.SNI) > 253 {
			return fmt.Errorf("invalid tls.sni %q", c.TLS.SNI)
		}
	}
	if c.KCP.SndWnd <= 0 || c.KCP.RcvWnd <= 0 {
		return errors.New("kcp.sndwnd and kcp.rcvwnd must be > 0")
	}
	if c.KeepaliveInterval <= 0 {
		return errors.New("keepalive_interval must be > 0")
	}
	if c.SessionTimeout <= 0 {
		return errors.New("session_timeout must be > 0")
	}
	if c.PendingLimit <= 0 {
		return errors.New("pending_limit must be > 0")
	}
	if c.PendingTimeout <= 0 {
		return errors.New("pending_timeout must be > 0")
	}
	if c.ConnNum <= 0 {
		return errors.New("conn_num must be > 0")
	}
	if c.LocalIP != "" {
		ip, err := netip.ParseAddr(c.LocalIP)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("local_ip %q must be a valid IPv4 or IPv6 address", c.LocalIP)
		}
		ip = ip.Unmap()
		if tunnelIP.IsValid() && ip.Is6() != tunnelIP.Is6() {
			return fmt.Errorf("local_ip %q address family does not match tunnel address %s", c.LocalIP, tunnelIP)
		}
	}
	if c.GatewayMAC != "" {
		mac, err := net.ParseMAC(c.GatewayMAC)
		if err != nil || len(mac) != 6 {
			return fmt.Errorf("gateway_mac %q must be a valid 6-byte MAC address", c.GatewayMAC)
		}
	}
	if (c.SOCKS5.Username == "") != (c.SOCKS5.Password == "") {
		return errors.New("socks5.username and socks5.password must both be set or both be empty")
	}
	if (c.HTTP.Username == "") != (c.HTTP.Password == "") {
		return errors.New("http.username and http.password must both be set or both be empty")
	}

	if mode == "client" {
		if !c.SkipInboundCheck && c.SOCKS5.Listen == "" && c.HTTP.Listen == "" && c.VLESS.Listen == "" && c.Forward.Listen == "" {
			return errors.New("at least one inbound (socks5.listen, http.listen, vless.listen, or forward.listen) must be configured")
		}
		if c.SOCKS5.Listen != "" && !c.SkipInboundCheck {
			if _, _, err := net.SplitHostPort(c.SOCKS5.Listen); err != nil {
				return fmt.Errorf("invalid socks5.listen %q: %w", c.SOCKS5.Listen, err)
			}
		}
		if c.HTTP.Listen != "" && !c.SkipInboundCheck {
			if _, _, err := net.SplitHostPort(c.HTTP.Listen); err != nil {
				return fmt.Errorf("invalid http.listen %q: %w", c.HTTP.Listen, err)
			}
		}
		if c.VLESS.Listen != "" && !c.SkipInboundCheck {
			if _, _, err := net.SplitHostPort(c.VLESS.Listen); err != nil {
				return fmt.Errorf("invalid vless.listen %q: %w", c.VLESS.Listen, err)
			}
			if _, err := ParseUUID(c.VLESS.UUID); err != nil {
				return fmt.Errorf("invalid vless.uuid: %w", err)
			}
		}
		if c.Forward.Listen != "" && !c.SkipInboundCheck {
			if _, _, err := net.SplitHostPort(c.Forward.Listen); err != nil {
				return fmt.Errorf("invalid forward.listen %q: %w", c.Forward.Listen, err)
			}
			if _, _, err := net.SplitHostPort(c.Forward.Target); err != nil {
				return fmt.Errorf("invalid forward.target %q: %w", c.Forward.Target, err)
			}
		}
		seenLocal := make(map[string]string)
		if c.SkipInboundCheck {
			return nil
		}
		for _, item := range []struct {
			name string
			addr string
		}{
			{"socks5.listen", c.SOCKS5.Listen},
			{"http.listen", c.HTTP.Listen},
			{"vless.listen", c.VLESS.Listen},
			{"forward.listen", c.Forward.Listen},
		} {
			if item.addr == "" {
				continue
			}
			if prev, dup := seenLocal[item.addr]; dup {
				return fmt.Errorf("duplicate inbound listen address %q shared by %s and %s", item.addr, prev, item.name)
			}
			seenLocal[item.addr] = item.name
		}
	}
	return nil
}

// ParseIPHostPort parses an IPv4, bracketed IPv6, or wildcard ":port" host:port string
// (e.g. "203.0.113.10:443", "[2001:db8::10]:443", "[::]:443", or ":443") into a
// normalized netip.Addr and TCP port. An empty host ":port" maps to "::" (dual-stack).
func ParseIPHostPort(addr string) (netip.Addr, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	var ip netip.Addr
	if host == "" {
		ip = netip.IPv6Unspecified()
	} else {
		parsed, err := netip.ParseAddr(host)
		if err != nil || parsed.Zone() != "" {
			return netip.Addr{}, 0, fmt.Errorf("host %q must be a valid IPv4 or IPv6 address", host)
		}
		ip = parsed.Unmap()
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return netip.Addr{}, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip, uint16(portNum), nil
}

// ParseUUID parses a canonical 36-char hyphenated UUID or 32-char hex string into 16 bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid %q must contain 32 hex chars", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid hex in uuid %q", s)
	}
	copy(out[:], b)
	return out, nil
}

func ParseIPv4HostPort(addr string) ([4]byte, uint16, error) {
	var ip4 [4]byte
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return ip4, 0, fmt.Errorf("split host:port %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ip4, 0, fmt.Errorf("host %q must be an IPv4 address in v1", host)
	}
	copy(ip4[:], ip.To4())
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return ip4, 0, fmt.Errorf("invalid port %q", portStr)
	}
	return ip4, uint16(portNum), nil
}
