package panel

import (
	"encoding/json"
	"fmt"
	"strings"
)

// StringOrArray is a type that can unmarshal from either a JSON string or an array of strings.
// When it's an array, the elements are joined with newlines.
type StringOrArray string

func (s *StringOrArray) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = StringOrArray(str)
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*s = StringOrArray(strings.Join(arr, "\n"))
		return nil
	}
	return fmt.Errorf("StringOrArray: expected string or []string, got %s", string(data))
}

// MachineNode is a single node bound to a machine (via WS auth.success / sync.nodes).
type MachineNode struct {
	ID   int    `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// MachineNodesResponse is returned by POST /api/v2/server/machine/nodes.
type MachineNodesResponse struct {
	Nodes      []MachineNode     `json:"nodes"`
	BaseConfig MachineBaseConfig `json:"base_config"`
}

// MachineBaseConfig holds polling intervals for machine mode.
type MachineBaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// AuthInfo carries the initial machine state from WS auth.success.
type AuthInfo struct {
	MachineID    int
	Nodes        []MachineNode
	PushInterval int
	PullInterval int
}

// BaseConfig holds node-level intervals (legacy; kept for WS payload compat).
type BaseConfig struct {
	PushInterval int `json:"push_interval"`
	PullInterval int `json:"pull_interval"`
}

// NodeConfig is the node configuration delivered via WS sync.config.
type NodeConfig struct {
	// NodeID is populated in machine-mode WS events for routing.
	NodeID          int                    `json:"node_id,omitempty"`
	Protocol        string                 `json:"protocol"`
	ListenIP        string                 `json:"listen_ip"`
	ServerPort      int                    `json:"server_port"`
	Network         string                 `json:"network"`
	NetworkSettings map[string]interface{} `json:"networkSettings"`
	BaseConfig      BaseConfig             `json:"base_config"`
	// MaintenanceMode is set by the panel when the whole service is in
	// maintenance. It is intentionally NOT mapped into model.NodeSpec: it must
	// never participate in the kernel config hash (toggling maintenance must
	// not restart inbounds).
	MaintenanceMode bool        `json:"maintenance_mode,omitempty"`
	Routes          []RouteRule `json:"routes"`

	// Kernel settings (Fboard extension)
	KernelLogLevel   string            `json:"kernel_log_level,omitempty"` // "info", "warn", etc.
	CustomOutbounds  []OutboundConfig  `json:"custom_outbounds,omitempty"`
	CustomRoutes     []map[string]any  `json:"custom_routes,omitempty"`
	CustomRouteRules []CustomRouteRule `json:"custom_route_rules,omitempty"`

	// Certificate settings (Fboard extension)
	CertConfig *CertConfig `json:"cert_config,omitempty"`
	AutoTLS    bool        `json:"auto_tls,omitempty"` // Deprecated: use CertConfig
	Domain     string      `json:"domain,omitempty"`   // Deprecated: use CertConfig

	// Shadowsocks
	Cipher    string `json:"cipher,omitempty"`
	Plugin    string `json:"plugin,omitempty"`
	PluginOpt string `json:"plugin_opts,omitempty"`
	ServerKey string `json:"server_key,omitempty"`

	// VMess / VLESS
	TLS         int                    `json:"tls,omitempty"`
	Flow        string                 `json:"flow,omitempty"`
	Decryption  string                 `json:"decryption,omitempty"`
	TLSSettings map[string]interface{} `json:"tls_settings,omitempty"`

	// Trojan
	Host       string `json:"host,omitempty"`
	ServerName string `json:"server_name,omitempty"`

	// Hysteria
	Version      int    `json:"version,omitempty"`
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	Obfs         string `json:"obfs,omitempty"`
	ObfsPassword string `json:"obfs-password,omitempty"`
	// ListenPorts is an optional Hy2 multi-port listen range (e.g. "10000-20000")
	// for client UDP port hopping. Empty means listen only on ServerPort.
	// Realms mode ignores this field.
	ListenPorts string `json:"listen_ports,omitempty"`
	// Realm is a full Hysteria Realms URI, e.g. realm://token@host/name
	// (optional realm+http://). Empty means ordinary Hy2 listen.
	Realm string `json:"realm,omitempty"`
	// RealmInsecure skips TLS verification for the Realms rendezvous
	// HTTPS client only (not Hy2 TLS allow_insecure).
	RealmInsecure bool `json:"realm_insecure,omitempty"`

	// TUIC
	CongestionControl string `json:"congestion_control,omitempty"`

	// AnyTLS
	PaddingScheme StringOrArray `json:"padding_scheme,omitempty"`

	// Mieru
	Transport      string `json:"transport,omitempty"`
	TrafficPattern string `json:"traffic_pattern,omitempty"`
	Multiplexing   string `json:"multiplexing,omitempty"`

	// ShadowQUIC
	// JLSUpstream is the camouflage target (host:port), required by the protocol.
	JLSUpstream string `json:"jls_upstream,omitempty"`
	// ZeroRTT enables 0-RTT for ShadowQUIC QUIC transport.
	ZeroRTT bool `json:"zero_rtt,omitempty"`
	// ALPN is optional; defaults to ["h3"] on the node when empty.
	ALPN []string `json:"alpn,omitempty"`

	// Sudoku
	SudokuConfig *SudokuConfig `json:"sudoku_config,omitempty"`

	// TrustTunnel (Xray proxy/trusttunnel: HTTP/1.1 + HTTP/2 CONNECT, Basic auth)
	TrustTunnelHostname            string   `json:"trusttunnel_hostname,omitempty"`
	TrustTunnelUpstreamProtocol    string   `json:"trusttunnel_upstream_protocol,omitempty"`
	TrustTunnelCustomSNI           string   `json:"trusttunnel_custom_sni,omitempty"`
	TrustTunnelHasIPv6             bool     `json:"trusttunnel_has_ipv6,omitempty"`
	TrustTunnelAntiDPI             bool     `json:"trusttunnel_anti_dpi,omitempty"`
	TrustTunnelClientRandomPrefix  string   `json:"trusttunnel_client_random_prefix,omitempty"`
	TrustTunnelClientRandomAuthKey string   `json:"trusttunnel_client_random_auth_key,omitempty"`
	TrustTunnelDNSUpstreams        []string `json:"trusttunnel_dns_upstreams,omitempty"`
	TrustTunnelSkipVerification    bool     `json:"trusttunnel_skip_verification,omitempty"`

	// MASQUE (Xray proxy/masque: CONNECT-IP over HTTP/3 + QUIC, dual-mode)
	MasqueAddresses          []string `json:"masque_addresses,omitempty"`
	MasqueAdvertiseRoutes    []string `json:"masque_advertise_routes,omitempty"`
	MasquePath               string   `json:"masque_path,omitempty"`
	MasqueMTU                int      `json:"masque_mtu,omitempty"`
	MasqueServerName         string   `json:"masque_server_name,omitempty"`
	MasqueAllowInsecure      bool     `json:"masque_allow_insecure,omitempty"`
	MasqueEndpointPrivateKey string   `json:"masque_endpoint_private_key,omitempty"`

	// Snell (sing-snell v5 server / v4-v6 client)
	SnellVersion int    `json:"snell_version,omitempty"`
	SnellPSK     string `json:"snell_psk,omitempty"`
	SnellObfs    string `json:"snell_obfs,omitempty"`
	SnellV6Mode  string `json:"snell_v6_mode,omitempty"`

	// Tsubasa (AFK-in-RL/tsubasa VPN/UDP tunnel; see internal/tsubasa)
	TsubasaMode           string  `json:"tsubasa_mode,omitempty"`
	TsubasaUpstream       string  `json:"tsubasa_upstream,omitempty"`
	TsubasaTransport      string  `json:"tsubasa_transport,omitempty"`
	TsubasaMTU            int     `json:"tsubasa_mtu,omitempty"`
	TsubasaWindow         string  `json:"tsubasa_window,omitempty"`
	TsubasaPolicy         string  `json:"tsubasa_policy,omitempty"`
	TsubasaObfs           bool    `json:"tsubasa_obfs,omitempty"`
	TsubasaObfsPrefix     string  `json:"tsubasa_obfs_prefix,omitempty"`
	TsubasaLook           string  `json:"tsubasa_look,omitempty"`
	TsubasaLookSite       string  `json:"tsubasa_look_site,omitempty"`
	TsubasaFEC            bool    `json:"tsubasa_fec,omitempty"`
	TsubasaFECGen         int     `json:"tsubasa_fec_gen,omitempty"`
	TsubasaFECMin         int     `json:"tsubasa_fec_min,omitempty"`
	TsubasaFECTarget      float64 `json:"tsubasa_fec_target,omitempty"`
	TsubasaHARQ           bool    `json:"tsubasa_harq,omitempty"`
	TsubasaCC             bool    `json:"tsubasa_cc,omitempty"`
	TsubasaCCCompete      bool    `json:"tsubasa_cc_compete,omitempty"`
	TsubasaReorder        bool    `json:"tsubasa_reorder,omitempty"`
	TsubasaIdleSecs       int     `json:"tsubasa_idle_secs,omitempty"`
	TsubasaWorkers        int     `json:"tsubasa_workers,omitempty"`
	TsubasaTunName        string  `json:"tsubasa_tun_name,omitempty"`
	TsubasaTunAddr        string  `json:"tsubasa_tun_addr,omitempty"`
	TsubasaTunMTU         int     `json:"tsubasa_tun_mtu,omitempty"`
	TsubasaGateway        bool    `json:"tsubasa_gateway,omitempty"`
	TsubasaMulti          bool    `json:"tsubasa_multi,omitempty"`
	TsubasaClientToClient bool    `json:"tsubasa_client_to_client,omitempty"`

	// Multiplex
	Multiplex *MultiplexConfig `json:"multiplex,omitempty"`

	// Proxy Protocol (supports both top-level and networkSettings for compatibility)
	AcceptProxyProtocol bool `json:"accept_proxy_protocol,omitempty"`
}

// GetProxyProtocol returns true if AcceptProxyProtocol is set either at node level
// or in networkSettings (for panel compatibility).
func (nc *NodeConfig) GetProxyProtocol() bool {
	if nc.AcceptProxyProtocol {
		return true
	}
	if nc.NetworkSettings != nil {
		if v, ok := nc.NetworkSettings["acceptProxyProtocol"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

type MultiplexConfig struct {
	Enabled        bool          `json:"enabled"`
	Protocol       string        `json:"protocol"`
	MaxConnections int           `json:"max_connections"`
	MinStreams     int           `json:"min_streams"`
	MaxStreams     int           `json:"max_streams"`
	Padding        bool          `json:"padding"`
	Brutal         *BrutalConfig `json:"brutal,omitempty"`
}

type BrutalConfig struct {
	Enabled  bool `json:"enabled"`
	UpMbps   int  `json:"up_mbps"`
	DownMbps int  `json:"down_mbps"`
}

type SudokuConfig struct {
	AEADMethod         string   `json:"aead_method,omitempty"`
	PaddingMin         *int     `json:"padding_min,omitempty"`
	PaddingMax         *int     `json:"padding_max,omitempty"`
	TableType          string   `json:"table_type,omitempty"`
	HandshakeTimeout   *int     `json:"handshake_timeout,omitempty"`
	EnablePureDownlink *bool    `json:"enable_pure_downlink,omitempty"`
	CustomTable        string   `json:"custom_table,omitempty"`
	CustomTables       []string `json:"custom_tables,omitempty"`
	DisableHTTPMask    bool     `json:"disable_http_mask,omitempty"`
	HTTPMaskMode       string   `json:"http_mask_mode,omitempty"`
	HTTPMaskTLS        *bool    `json:"http_mask_tls,omitempty"`
	HTTPMaskHost       string   `json:"http_mask_host,omitempty"`
	PathRoot           string   `json:"path_root,omitempty"`
	Fallback           string   `json:"fallback,omitempty"`
	Multiplex          string   `json:"multiplex,omitempty"` // off|auto|on
}

// CertConfig holds certificate automation settings from the panel.
// The panel may send the mode field as either "cert_mode" or "mode";
// a custom UnmarshalJSON handles both.
type CertConfig struct {
	CertMode    string            `json:"cert_mode"`    // none, dns, http, self, file, content
	Domain      string            `json:"domain"`       // Certificate domain
	Email       string            `json:"email"`        // ACME email
	DNSProvider string            `json:"dns_provider"` // dns mode: cloudflare, alidns, etc.
	DNSEnv      map[string]string `json:"dns_env"`      // Provider-specific API keys/tokens
	HTTPPort    int               `json:"http_port"`    // ACME HTTP-01 local port (default 80)
	CertFile    string            `json:"cert_file"`    // file mode: path to cert file
	KeyFile     string            `json:"key_file"`     // file mode: path to key file
	CertContent string            `json:"cert_content"` // content mode: certificate raw string
	KeyContent  string            `json:"key_content"`  // content mode: private key raw string
}

func (c *CertConfig) UnmarshalJSON(data []byte) error {
	type plain CertConfig
	var raw struct {
		plain
		ModeFallback string `json:"mode"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*c = CertConfig(raw.plain)
	if c.CertMode == "" && raw.ModeFallback != "" {
		c.CertMode = raw.ModeFallback
	}
	return nil
}

// OutboundConfig defines a custom outbound for kernel
type OutboundConfig struct {
	Tag      string         `json:"tag"`                 // Unique tag for routing
	Protocol string         `json:"protocol"`            // vmess, vless, shadowsocks, wireguard, etc.
	Settings map[string]any `json:"settings,omitempty"`  // Protocol-specific settings
	ProxyTag string         `json:"proxy_tag,omitempty"` // Chain proxy: next outbound tag
}

type RouteRule struct {
	ID          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue string   `json:"action_value,omitempty"`
}

type CustomRouteRule struct {
	Name     string      `json:"name,omitempty"`
	Disabled bool        `json:"disabled,omitempty"`
	Match    RouteMatch  `json:"match,omitempty"`
	Action   RouteAction `json:"action"`
}

type RouteMatch struct {
	Domains        []string `json:"domains,omitempty"`
	DomainSuffixes []string `json:"domain_suffixes,omitempty"`
	IPCIDRs        []string `json:"ip_cidrs,omitempty"`
	Ports          []string `json:"ports,omitempty"`
	Networks       []string `json:"networks,omitempty"`
	SourceCIDRs    []string `json:"source_cidrs,omitempty"`
	SourcePorts    []string `json:"source_ports,omitempty"`
}

type RouteAction struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
}

// User represents a user returned by the panel
type User struct {
	ID          int    `json:"id"`
	UUID        string `json:"uuid"`
	SpeedLimit  int    `json:"speed_limit"`  // Mbps, 0 = unlimited
	DeviceLimit int    `json:"device_limit"` // max devices, 0 = unlimited
}

type UsersResponse struct {
	Users []User `json:"users"`
}
