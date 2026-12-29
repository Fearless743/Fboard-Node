package xray

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

// muxInSettings selects where multiplex settings are emitted for outbounds.
// The vendored kernel reads the legacy top-level "mux" field; newer Xray-core
// (>= 26.9) reads "settings.multiplex" and rejects the legacy field. Flip this
// constant when vendoring a newer kernel — the input side already accepts both.
const muxInSettings = false

// firstMap returns the first element of a decoded JSON/YAML array when it is a
// map, so legacy nested outbound settings can be unwrapped generically.
func firstMap(v any) map[string]any {
	switch xs := v.(type) {
	case []any:
		if len(xs) > 0 {
			if m, ok := xs[0].(map[string]any); ok {
				return m
			}
		}
	case []map[string]any:
		if len(xs) > 0 {
			return xs[0]
		}
	}
	return nil
}

// mergeMissing copies src keys into dst without overwriting existing values,
// so an explicit flat field always wins over a legacy nested one.
func mergeMissing(dst, src map[string]any) {
	if len(src) == 0 {
		return
	}
	for k, v := range src {
		if k == "users" || k == "vnext" || k == "servers" {
			continue
		}
		if _, exists := dst[k]; !exists {
			dst[k] = v
		}
	}
}

// normalizeOutboundSettings converts legacy nested outbound settings into the
// flat form understood by both the vendored kernel and current Xray-core.
// "vnext" (VLESS/VMess) and "servers" (SS/Trojan/Socks/HTTP) are unwrapped to
// their first endpoint, and that endpoint's first user is lifted up as well.
// The input map is never mutated.
func normalizeOutboundSettings(settings map[string]any) map[string]any {
	if len(settings) == 0 {
		return nil
	}
	out := make(map[string]any, len(settings))
	for k, v := range settings {
		if k == "vnext" || k == "servers" {
			continue
		}
		out[k] = v
	}
	var endpoint map[string]any
	for _, key := range []string{"vnext", "servers"} {
		if m := firstMap(settings[key]); m != nil {
			endpoint = m
			break
		}
	}
	mergeMissing(out, endpoint)
	if endpoint != nil {
		mergeMissing(out, firstMap(endpoint["users"]))
	}
	return out
}

// normalizeOutbound normalizes a whole outbound object: settings are flattened
// and mux settings are placed where the vendored kernel expects them. It does
// not mutate the input.
func normalizeOutbound(raw M) M {
	if raw == nil {
		return nil
	}
	out := make(M, len(raw)+1)
	for k, v := range raw {
		if k == "settings" || k == "mux" {
			continue
		}
		out[k] = v
	}
	settings := normalizeOutboundSettings(toAnyMapNullable(raw["settings"]))
	if muxInSettings {
		if legacy, ok := toAnyMap(raw["mux"]); ok && len(legacy) > 0 {
			if settings == nil {
				settings = make(map[string]any)
			}
			if _, exists := settings["multiplex"]; !exists {
				settings["multiplex"] = legacy
			}
		}
	} else if settings != nil {
		if mx, ok := settings["multiplex"].(map[string]any); ok {
			out["mux"] = mx
			delete(settings, "multiplex")
		}
	}
	if len(settings) > 0 {
		out["settings"] = settings
	}
	return out
}

// toAnyMapNullable is toAnyMap without the ok result, for map-valued fields.
func toAnyMapNullable(v any) map[string]any {
	m, _ := toAnyMap(v)
	return m
}

// privateIPCidrs lists RFC 1918 and other private/reserved IPv4+IPv6 ranges.
var privateIPCidrs = []string{
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"fc00::/7",
	"fe80::/10",
	"::1/128",
}

var (
	tfoOnce      sync.Once
	tfoAvailable bool
)

// tcpFastOpenServerEnabled reports whether the kernel allows TCP Fast Open on
// listening sockets. Linux exposes this as a bitmask in tcp_fastopen: bit 1
// (0x2) enables server-side TFO. Reading it lets us enable TFO by default on
// capable hosts without ever issuing a setsockopt that could fail and take the
// inbound down on kernels that do not support it.
func tcpFastOpenServerEnabled() bool {
	tfoOnce.Do(func() {
		data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
		if err != nil {
			return
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			return
		}
		tfoAvailable = v&0x2 != 0
	})
	return tfoAvailable
}

// resolveTCPFastOpen maps the config value to a boolean. Unknown/empty values
// fall back to auto-detection, so an operator can always force it off with
// "off" if a particular network path misbehaves.
func resolveTCPFastOpen(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "false", "disable", "disabled":
		return false
	case "on", "true", "enable", "enabled":
		return true
	default:
		return tcpFastOpenServerEnabled()
	}
}

// applyTCPFastOpen adds tcpFastOpen to TCP-based inbounds only. QUIC-based
// protocols (hysteria, tuic, masque, …) are skipped because they have no TCP
// handshake to save. Existing sockopt fields are preserved.
func applyTCPFastOpen(inbound M, enabled bool) {
	if inbound == nil || !enabled {
		return
	}
	ss, ok := inbound["streamSettings"].(M)
	if !ok {
		return
	}
	network, _ := ss["network"].(string)
	switch strings.ToLower(network) {
	case "tcp", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp", "":
	default:
		return
	}
	sockopt, _ := ss["sockopt"].(M)
	if sockopt == nil {
		sockopt = M{}
		ss["sockopt"] = sockopt
	}
	if _, exists := sockopt["tcpFastOpen"]; !exists {
		sockopt["tcpFastOpen"] = true
	}
}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-supplied file paths are untrusted: drop an ECH key_path that
	// escapes the whitelist before anything attempts to read it.
	sanitizeECHKeyPath(nc, kcfg.ConfigDir)

	// Panel-defined custom outbounds (structured, converted to Xray native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToXray(co))
		tags[strings.ToLower(co.Tag)] = true
	}

	// Static outbounds from local config file
	for _, co := range kcfg.CustomOutbound {
		tag, _ := co["tag"].(string)
		if tag != "" {
			tags[strings.ToLower(tag)] = true
		}
		outbounds = append(outbounds, normalizeOutbound(M(co)))
	}

	// Add default outbounds only if not already defined (Issue #1: Panel priority)
	if !tags["direct"] {
		outbounds = append([]M{{"protocol": "freedom", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		// block is often added after direct but before others for safety
		outbounds = append(outbounds, M{"protocol": "blackhole", "tag": "block"})
	}

	// Per-connection pipe buffer (KiB). Xray defaults to 512 KiB on amd64, which
	// is far larger than needed for proxy traffic and inflates RSS under many
	// concurrent connections. 16 KiB still absorbs a typical TLS/application
	// record while keeping the ceiling low. Operators can raise it via
	// kernel.buffer_size or a custom policy.levels.0.bufferSize override.
	bufferSizeKiB := kcfg.BufferSize
	if bufferSizeKiB <= 0 {
		bufferSizeKiB = 16
	}

	cfg := M{
		"log": M{
			"loglevel": xrayLogLevel(kcfg.LogLevel),
			// "none" is required: empty string means Console in xray's conf
			// builder, which floods access logs under high concurrency and
			// inflates RSS / steals CPU from the data path.
			"access": "none",
		},
		"stats": M{},
		"policy": M{
			"levels": M{
				"0": M{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
					// Cap internal uplink/downlink pipes. The value is KiB
					// (xray multiplies by 1024 when building policy).
					"bufferSize": bufferSizeKiB,
					// Fail slow handshakes sooner so half-open conns release
					// their buffers/goroutines instead of sitting for 60s.
					"handshake": 8,
					// Idle timeout (seconds). Default xray is 300s; keep a
					// moderate value so abandoned sockets free memory.
					"connIdle": 180,
				},
			},
			// System-level inbound/outbound counters are unused by the panel
			// (we only read per-user stats). Disabling them avoids wrapping
			// every connection in an extra CounterConnection.
			"system": M{
				"statsInboundUplink":    false,
				"statsInboundDownlink":  false,
				"statsOutboundUplink":   false,
				"statsOutboundDownlink": false,
			},
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		applyTCPFastOpen(inbound, resolveTCPFastOpen(kcfg.TCPFastOpen))
		cfg["inbounds"] = []M{inbound}
	} else {
		nlog.Core().Warn("xray: unsupported protocol, no inbound configured",
			"protocol", nc.Protocol,
			"supported", "vmess, vless, trojan, shadowsocks, hysteria, socks, http, tuic, anytls, naive, mieru, shadowquic, sudoku, trusttunnel, masque, snell, tsubasa")
	}

	// Merge panel routes and static config routes
	cfg["routing"] = buildRouting(nc.Routes, nc.CustomRouteRules, mergeRouteList(nc.CustomRoutes, kcfg.CustomRoute))

	mergeCustomXray(cfg, kcfg)
	return cfg
}

// outboundConfigToXray converts a structured OutboundConfig (from the panel)
// into an Xray outbound object. Protocol-specific fields go inside "settings",
// chain proxying uses "proxySettings". Legacy nested settings and the mux
// field position are normalized so panel configs keep working after a kernel
// upgrade (#7505 / #7364).
func outboundConfigToXray(oc model.OutboundConfig) M {
	m := M{
		"protocol": oc.Protocol,
		"tag":      oc.Tag,
	}
	if len(oc.Settings) > 0 {
		m["settings"] = oc.Settings
	}
	m = normalizeOutbound(m)
	if oc.ProxyTag != "" {
		m["proxySettings"] = M{"tag": oc.ProxyTag}
	}
	return m
}

func mergeRouteList(a, b []map[string]any) []map[string]any {
	res := make([]map[string]any, 0, len(a)+len(b))
	res = append(res, a...)
	res = append(res, b...)
	return res
}

// validateCustomLimits caps merged custom outbounds/routes (panel-supplied +
// static file config) before they are compiled into the kernel config.
// Unbounded lists inflate kernel memory and per-connection match cost, so
// exceeding the cap fails the build instead of starting a bloated kernel.
func validateCustomLimits(kcfg config.KernelConfig, nc *model.NodeSpec) error {
	if nc == nil {
		return nil
	}
	if n := len(nc.CustomOutbounds) + len(kcfg.CustomOutbound); n > model.MaxCustomOutbounds {
		return fmt.Errorf("custom outbounds exceed max %d (got %d)", model.MaxCustomOutbounds, n)
	}
	if n := len(nc.CustomRoutes) + len(nc.CustomRouteRules) + len(kcfg.CustomRoute); n > model.MaxCustomRoutes {
		return fmt.Errorf("custom routes exceed max %d (got %d)", model.MaxCustomRoutes, n)
	}
	return nil
}

// sanitizeECHKeyPath drops a panel-supplied tls_settings.ech.key_path that
// fails the cert file whitelist, before anything attempts to read it.
// Inline ech.key is unaffected.
func sanitizeECHKeyPath(nc *model.NodeSpec, configDir string) {
	if nc == nil || len(nc.TLSSettings) == 0 {
		return
	}
	raw, ok := nc.TLSSettings["ech"]
	if !ok {
		return
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return
	}
	kp, _ := m["key_path"].(string)
	if strings.TrimSpace(kp) == "" {
		return
	}
	if err := config.ValidateCertFilePath(kp, configDir); err != nil {
		nlog.Core().Warn("ECH key_path rejected by whitelist, ignoring", "error", err)
		delete(m, "key_path")
	}
}

// mergeCustomXray deep-merges a custom Xray config file into the generated config.
// Merge strategy (compatible with V2bX/XrayR custom DNS etc.):
//   - dns: custom replaces auto-generated
//   - outbounds: custom entries appended
//   - routing.rules: custom rules prepended (matched first)
//   - policy, api: custom deep-merges
//   - inbounds: NOT merged (panel-managed, authoritative)
func mergeCustomXray(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom xray config", "error", err)
		return
	}
	if custom == nil {
		return
	}

	// dns — custom replaces (same as V2bX DnsConfigPath)
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// routing — merge sub-fields
	if customRouting, ok := custom["routing"]; ok {
		if customRoutingMap, ok := customRouting.(map[string]any); ok {
			mergeCustomXrayRouting(cfg, customRoutingMap)
		}
	}

	// policy — deep-merge so operators can raise bufferSize / timeouts without
	// losing the auto-generated statsUser* flags.
	if customPolicy, ok := custom["policy"]; ok {
		if customPolicyMap, ok := toAnyMap(customPolicy); ok {
			mergeCustomXrayPolicy(cfg, customPolicyMap)
		}
	}

	// other top-level keys (api, transport, etc.) — custom overrides,
	// but we protect auto-generated inbounds, stats, log, routing, outbounds, policy
	protected := map[string]bool{
		"inbounds": true, "outbounds": true, "routing": true,
		"dns": true, "log": true, "stats": true, "policy": true,
	}
	for k, v := range custom {
		if !protected[k] {
			cfg[k] = v
		}
	}
}

// mergeCustomXrayPolicy deep-merges a custom policy block into the generated
// one. levels and system are merged key-by-key so a partial override (e.g.
// only bufferSize) does not wipe statsUserUplink / statsUserDownlink.
func mergeCustomXrayPolicy(cfg M, customPolicy map[string]any) {
	policy, ok := cfg["policy"].(M)
	if !ok {
		policy = M{}
		cfg["policy"] = policy
	}

	if customLevels, ok := toAnyMap(customPolicy["levels"]); ok {
		levels, _ := policy["levels"].(M)
		if levels == nil {
			levels = M{}
			policy["levels"] = levels
		}
		for levelKey, levelVal := range customLevels {
			customLevel, ok := toAnyMap(levelVal)
			if !ok {
				levels[levelKey] = levelVal
				continue
			}
			existing, _ := levels[levelKey].(M)
			if existing == nil {
				existing = M{}
			}
			for k, v := range customLevel {
				existing[k] = v
			}
			levels[levelKey] = existing
		}
	}

	if customSystem, ok := toAnyMap(customPolicy["system"]); ok {
		system, _ := policy["system"].(M)
		if system == nil {
			system = M{}
		}
		for k, v := range customSystem {
			system[k] = v
		}
		policy["system"] = system
	}

	for k, v := range customPolicy {
		if k == "levels" || k == "system" {
			continue
		}
		policy[k] = v
	}
}

// toAnyMap normalises map values that may arrive from JSON/YAML unmarshalling
// of custom configs. M is an alias of map[string]interface{}, so a single case
// covers both.
func toAnyMap(v any) (map[string]any, bool) {
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	return nil, false
}

func mergeCustomXrayRouting(cfg M, customRouting map[string]any) {
	routing, ok := cfg["routing"].(M)
	if !ok {
		routing = M{}
		cfg["routing"] = routing
	}

	// rules — custom rules prepended (so they match before panel rules)
	if v, ok := customRouting["rules"]; ok {
		if existing, ok := routing["rules"].([]M); ok {
			routing["rules"] = kernel.MergePrependList(existing, v)
		}
	}

	// domainStrategy, balancers, etc. — custom overrides
	for k, v := range customRouting {
		if k == "rules" {
			continue
		}
		routing[k] = v
	}
}

func xrayLogLevel(level string) string {
	switch level {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn":
		return "warning"
	case "error":
		return "error"
	case "fatal", "panic":
		return "error"
	default:
		return "warning"
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	listenAddr := "::"
	if nc.ListenIP != "" {
		listenAddr = nc.ListenIP
	}
	// Hy2 port hopping: optional listen_ports range (e.g. "10000-20000").
	// Xray PortList expands ranges into one UDP worker per port.
	// Realms mode ignores multi-port listen (rendezvous punches a single path).
	port := any(nc.ServerPort)
	if strings.EqualFold(nc.Protocol, "hysteria") &&
		strings.TrimSpace(nc.ListenPorts) != "" &&
		strings.TrimSpace(nc.Realm) == "" {
		port = strings.TrimSpace(nc.ListenPorts)
	}
	base := M{
		"tag":      nc.Protocol + "-in",
		"listen":   listenAddr,
		"port":     port,
		"protocol": nc.Protocol,
		"streamSettings": M{
			"sockopt": M{
				"reusePort": true,
			},
		},
	}

	switch nc.Protocol {
	case "vmess":
		return buildVMess(base, nc, users, tc)
	case "vless":
		return buildVLESS(base, nc, users, tc)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "socks":
		return buildSocks(base, users)
	case "http":
		return buildHTTP(base, nc, users, tc)
	case "hysteria":
		return buildHysteria(base, nc, users, tc)
	case "tuic":
		return buildTUIC(base, nc, users, tc)
	case "anytls":
		return buildAnyTLS(base, nc, users, tc)
	case "naive":
		return buildNaive(base, nc, users, tc)
	case "mieru":
		return buildMieru(base, nc, users)
	case "shadowquic":
		return buildShadowQUIC(base, nc, users)
	case "sudoku":
		return buildSudoku(base, nc, users)
	case "trusttunnel":
		return buildTrustTunnel(base, nc, users, tc)
	case "masque":
		return buildMasque(base, nc, users, tc)
	case "snell":
		return buildSnell(base, nc, users)
	case "tsubasa":
		// tsubasa is a native TUN/UDP tunnel service, not an Xray inbound
		// (see tsubasa.go). Return nil so buildConfig leaves inbounds empty.
		return nil
	default:
		return nil
	}
}

// userEmailCache caches "user@<id>" strings to avoid repeated allocations.
// Index = userID. Grows on demand, never shrinks (user IDs are stable).
//
// The cache is process-wide because several panel instances can run xray
// kernels in one process; the mutex keeps concurrent Start/Reload calls from
// racing on the slice (which would otherwise grow it inconsistently and can
// panic under load).
var (
	userEmailMu    sync.RWMutex
	userEmailCache []string
)

// userEmail returns the stats-tracking email for a user.
// Format: "user@<id>" so we can parse back the user ID from stats counters.
// Results are cached per userID to avoid per-build allocations.
func userEmail(userID int) string {
	if userID < 0 {
		return "user@" + strconv.Itoa(userID)
	}

	userEmailMu.RLock()
	if userID < len(userEmailCache) {
		if s := userEmailCache[userID]; s != "" {
			userEmailMu.RUnlock()
			return s
		}
	}
	userEmailMu.RUnlock()

	s := "user@" + strconv.Itoa(userID)

	userEmailMu.Lock()
	if userID >= len(userEmailCache) {
		newCache := make([]string, userID+1)
		copy(newCache, userEmailCache)
		userEmailCache = newCache
	}
	userEmailCache[userID] = s
	userEmailMu.Unlock()
	return s
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"id":      u.UUID,
			"alterId": 0,
			"email":   userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		client := M{
			"id":    u.UUID,
			"email": userEmail(u.ID),
		}
		if nc.Flow != "" {
			client["flow"] = nc.Flow
		}
		clients = append(clients, client)
	}
	decryption := "none"
	if nc.Decryption != "" {
		decryption = nc.Decryption
	}
	base["settings"] = M{
		"clients":    clients,
		"decryption": decryption,
	}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, len(users))
	for i := range users {
		u := &users[i]
		clients[i] = M{
			"password": u.UUID,
			"email":    userEmail(u.ID),
		}
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)

	// Trojan requires TLS or Reality to be enabled.
	// If the panel didn't explicitly set TLS=1 or TLS=2, but we have certs,
	// we should enable a default TLS config to ensure the inbound can start.
	ss, _ := base["streamSettings"].(M)
	if security, ok := ss["security"].(string); !ok || (security != "tls" && security != "reality") {
		nc.TLS = 1 // Force internal state to trigger TLS build in applyStreamSettings
		applyStreamSettings(base, nc, tc)
	}

	return base
}

type ss2022Config struct {
	method string
	size   int
}

var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm":       {"2022-blake3-aes-128-gcm", 16},
	"2022-blake3-aes-256-gcm":       {"2022-blake3-aes-256-gcm", 32},
	"2022-blake3-chacha20-poly1305": {"2022-blake3-chacha20-poly1305", 32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	ss2022, isSS2022 := ss2022Methods[nc.Cipher]

	clients := make([]M, 0, len(users))

	if isSS2022 {
		// SS2022: server key at top level, per-user key must be Base64 of fixed-length raw bytes.
		// Only blake3-aes-* supports multi-user in Xray; chacha20 variant is single-user only.
		rawBuf := make([]byte, ss2022.size)
		for i := range users {
			u := &users[i]
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			copy(rawBuf, u.UUID)
			clients = append(clients, M{
				"password": base64.StdEncoding.EncodeToString(rawBuf),
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":   nc.Cipher,
			"password": normalizeSS2022Key(nc.ServerKey, ss2022.size),
			"clients":  clients,
			"network":  "tcp,udp",
		}
	} else {
		// Traditional ciphers: multi-user via clients array.
		// Each entry must carry its own "method" field for Xray to parse correctly.
		for i := range users {
			u := &users[i]
			clients = append(clients, M{
				"method":   nc.Cipher,
				"password": u.UUID,
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":  nc.Cipher,
			"clients": clients,
			"network": "tcp,udp",
		}
	}
	return base
}

func buildSocks(base M, users []model.UserSpec) M {
	base["protocol"] = "socks"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"auth":     "password",
		"accounts": accounts,
		"udp":      true,
	}
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["protocol"] = "http"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"accounts": accounts,
	}

	if nc.TLS == 1 {
		applyStreamSettings(base, nc, tc)
	}
	return base
}

// buildHysteria creates a Hysteria v2 inbound for xray-core.
func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Version != 2 {
		nlog.Core().Warn("xray: only supports hysteria v2, skipping v1 inbound")
		return nil
	}

	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"auth":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	hySettings := M{
		"version":        nc.Version,
		"udpIdleTimeout": 60,
	}
	// Hysteria Realms: full URI on hysteriaSettings (not listen address).
	if realm := strings.TrimSpace(nc.Realm); realm != "" {
		hySettings["realm"] = realm
		if nc.RealmInsecure {
			hySettings["realmInsecure"] = true
		}
	}

	ss := M{
		"network":          "hysteria",
		"hysteriaSettings": hySettings,
	}

	finalMask := M{}
	if nc.UpMbps > 0 || nc.DownMbps > 0 {
		quicParams := M{}
		if nc.UpMbps > 0 {
			quicParams["brutalUp"] = fmt.Sprintf("%d mbps", nc.UpMbps)
		}
		if nc.DownMbps > 0 {
			quicParams["brutalDown"] = fmt.Sprintf("%d mbps", nc.DownMbps)
		}
		finalMask["quicParams"] = quicParams
	}
	// Hysteria2 salamander UDP obfuscation via finalmask.
	if strings.EqualFold(nc.Obfs, "salamander") && nc.ObfsPassword != "" {
		finalMask["udp"] = []M{{
			"type": "salamander",
			"settings": M{
				"password": nc.ObfsPassword,
			},
		}}
	} else if nc.Obfs != "" && !strings.EqualFold(nc.Obfs, "salamander") {
		nlog.Core().Warn("xray hysteria: unsupported obfs type, only salamander is supported", "obfs", nc.Obfs)
	}
	if len(finalMask) > 0 {
		ss["finalMask"] = finalMask
	}

	if tc.HasCert() {
		ss["security"] = "tls"
		tlsCert := M{
			"certificate": []string{string(tc.CertPEM)},
			"key":         []string{string(tc.KeyPEM)},
		}
		tlsSettings := M{
			"certificates": []M{tlsCert},
			"alpn":         []string{"h3"},
		}
		serverName := nc.ServerName
		if serverName == "" && nc.Host != "" {
			serverName = nc.Host
		}
		if nc.TLSSettings != nil {
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
				serverName = fmt.Sprintf("%v", sn)
			}
		}
		if serverName != "" {
			tlsSettings["serverName"] = serverName
		}
		ss["tlsSettings"] = tlsSettings
	} else {
		nlog.Core().Warn("hysteria requires TLS certificate files; configure cert_mode (self, file, http, dns, or content)")
	}

	if nc.GetProxyProtocol() {
		ss["sockopt"] = M{"acceptProxyProtocol": true}
	}

	base["streamSettings"] = ss
	return base
}

func applyStreamSettings(base M, nc *model.NodeSpec, tc kernel.TLSCert) {
	ss := M{}

	// Network / transport
	network := nc.Network
	if network == "" {
		network = "tcp"
	}
	ss["network"] = network

	isFakeTCP := false
	switch network {
	case "faketcp", "kcp-over-tcp", "kcp_over_tcp":
		ss["network"] = "faketcp"
		isFakeTCP = true
		ftSettings := M{}
		if nc.NetworkSettings != nil {
			for k, v := range nc.NetworkSettings {
				ftSettings[k] = v
			}
		}
		ss["faketcpSettings"] = ftSettings
	}

	switch network {
	case "ws":
		wsSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				wsSettings["path"] = v
			}
			headers := M{}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				if headersMap, ok := v.(map[string]interface{}); ok {
					for k, val := range headersMap {
						headers[k] = val
					}
				}
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				headers["Host"] = v
			}
			if len(headers) > 0 {
				wsSettings["headers"] = headers
			}
		}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["heartbeatPeriod"]; ok {
				wsSettings["heartbeatPeriod"] = v
			} else if v, ok := nc.NetworkSettings["heartbeat_period"]; ok {
				wsSettings["heartbeatPeriod"] = v
			}
		}
		if _, ok := wsSettings["heartbeatPeriod"]; !ok {
			wsSettings["heartbeatPeriod"] = 30
		}
		ss["wsSettings"] = wsSettings

	case "grpc":
		grpcSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				grpcSettings["serviceName"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				grpcSettings["serviceName"] = v
			}
		}
		ss["grpcSettings"] = grpcSettings

	case "httpupgrade":
		huSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				huSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				huSettings["host"] = v
			}
		}
		ss["httpupgradeSettings"] = huSettings

	case "h2", "http":
		ss["network"] = "h2"
		h2Settings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				h2Settings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				h2Settings["host"] = []interface{}{v}
			}
		}
		ss["httpSettings"] = h2Settings

	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		xhttpSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				xhttpSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				xhttpSettings["host"] = v
			}
			if v, ok := nc.NetworkSettings["mode"]; ok {
				xhttpSettings["mode"] = v
			}
			if v, ok := nc.NetworkSettings["extra"]; ok {
				// PHP sends empty arrays [] instead of {} for empty objects;
				// xray rejects [] for fields that expect objects (e.g. sockopt, tlsSettings).
				// Recursively strip empty arrays from the extra map before passing to xray.
				if m, ok := v.(map[string]interface{}); ok && len(m) > 0 {
					sanitizeEmptyArrays(m)
					xhttpSettings["extra"] = m
				}
			}
			// xhttp uplink/downlink separation: pass through a full streamSettings
			// object for the downlink when provided in networkSettings.
			for _, key := range []string{"downloadSettings", "download_settings"} {
				if v, ok := nc.NetworkSettings[key]; ok {
					if m, ok := v.(map[string]interface{}); ok && len(m) > 0 {
						sanitizeEmptyArrays(m)
						xhttpSettings["downloadSettings"] = m
					} else if v != nil {
						xhttpSettings["downloadSettings"] = v
					}
				}
			}
		}
		ss["xhttpSettings"] = xhttpSettings

	case "tcp":
		// default, no extra settings
	}

	// TLS
	if isFakeTCP && nc.TLS != 0 {
		// FakeTCP+KCP already performs its own TLS 1.3 camouflage and AEAD;
		// do not stack xray TLS/REALITY on top of it.
		nlog.Core().Warn("faketcp transport ignores node TLS setting (transport has built-in TLS camouflage)",
			"protocol", nc.Protocol,
			"tls", nc.TLS)
	}
	if nc.TLS == 1 && !isFakeTCP {
		if !tc.HasCert() {
			// No certificate material on this node (e.g. cert_mode=none behind
			// Cloudflare or another TLS-terminating reverse proxy): leave the
			// inbound in plaintext so the proxy's plain origin pull succeeds.
			// Setting security=tls with an empty certificates list would make
			// every handshake fail (Go TLS server with no certificates).
			// Mirrors wyx2685/v2node, where cert_mode none/"" skips TLS entirely.
			nlog.Core().Warn("tls requested but no certificate available; running plaintext (expecting TLS termination upstream, e.g. Cloudflare)",
				"protocol", nc.Protocol,
				"network", network)
		} else {
			tlsSettings := M{}
			serverName := nc.ServerName
			if serverName == "" && nc.Host != "" {
				serverName = nc.Host
			}
			if serverName != "" {
				tlsSettings["serverName"] = serverName
			}
			if nc.TLSSettings != nil {
				if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
					tlsSettings["serverName"] = sn
				}
				// ALPN: pass through (e.g. h3 for VLESS-TLS-SplitHTTP-H3)
				if v, ok := nc.TLSSettings["alpn"]; ok && v != nil {
					switch a := v.(type) {
					case []interface{}:
						alpn := make([]string, 0, len(a))
						for _, item := range a {
							alpn = append(alpn, fmt.Sprintf("%v", item))
						}
						if len(alpn) > 0 {
							tlsSettings["alpn"] = alpn
						}
					case []string:
						if len(a) > 0 {
							tlsSettings["alpn"] = a
						}
					}
				}
				// ECH server-side: extract key from tls_settings.ech
				if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
					tlsSettings["echServerKeys"] = echKeys
				}
			}
			tlsCert := M{
				"certificate": []string{string(tc.CertPEM)},
				"key":         []string{string(tc.KeyPEM)},
			}
			tlsSettings["certificates"] = []M{tlsCert}
			ss["security"] = "tls"
			ss["tlsSettings"] = tlsSettings
		}
	} else if nc.TLS == 2 && !isFakeTCP {
		ss["security"] = "reality"
		ss["realitySettings"] = buildRealitySettings(nc)
	}

	// Proxy Protocol
	if nc.GetProxyProtocol() {
		sockopt, ok := base["streamSettings"].(M)["sockopt"].(M)
		if !ok {
			sockopt = M{}
		}
		sockopt["acceptProxyProtocol"] = true
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
}

func buildRealitySettings(nc *model.NodeSpec) M {
	reality := M{"show": false}

	if nc.TLSSettings == nil {
		return reality
	}

	if pk, ok := nc.TLSSettings["private_key"]; ok {
		// Xray 只接受 base64.RawURLEncoding；面板历史数据可能是标准 Base64
		reality["privateKey"] = normalizeRealityKey(fmt.Sprintf("%v", pk))
	}
	if sid, ok := nc.TLSSettings["short_id"]; ok {
		switch v := sid.(type) {
		case string:
			reality["shortIds"] = []string{v}
		case []interface{}:
			ids := make([]string, 0, len(v))
			for _, item := range v {
				ids = append(ids, fmt.Sprintf("%v", item))
			}
			reality["shortIds"] = ids
		}
	}

	if dest, ok := nc.TLSSettings["dest"]; ok {
		destStr := fmt.Sprintf("%v", dest)
		reality["dest"] = destStr
	}
	if sn, ok := nc.TLSSettings["server_name"]; ok {
		reality["serverNames"] = []string{fmt.Sprintf("%v", sn)}
		if _, exists := reality["dest"]; !exists {
			reality["dest"] = fmt.Sprintf("%v:443", sn)
		}
	}

	// ECH server-side for REALITY: same tls_settings.ech config used by TLS.
	// When enabled, the REALITY listener decrypts ECH ClientHellos and uses
	// the inner hello for auth/routing.
	if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
		reality["echServerKeys"] = echKeys
	}

	return reality
}

func buildRouting(rules []model.RouteRule, customRouteRules []model.CustomRouteRule, customRules []map[string]any) M {
	var xrayRules []M

	// Structured custom routes now take the highest priority for panel-managed overrides.
	for _, rule := range customRouteRules {
		if rule.Disabled {
			continue
		}
		xrayRules = append(xrayRules, compileCustomRouteRule(rule)...)
	}

	// Raw custom routes remain the escape hatch, but no longer outrank structured rules.
	for _, cr := range customRules {
		xrayRules = append(xrayRules, M(cr))
	}

	xrayRules = append(xrayRules, M{
		"type":        "field",
		"ip":          privateIPCidrs,
		"outboundTag": "block",
	})

	for _, rule := range rules {
		xrayRules = append(xrayRules, compilePanelRouteRule(rule)...)
	}

	return M{
		"domainStrategy": "AsIs",
		"rules":          xrayRules,
	}
}

func compilePanelRouteRule(rule model.RouteRule) []M {
	if len(rule.Match) == 0 {
		return nil
	}
	match := model.RouteMatch{}
	for _, item := range rule.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "geoip:") || strings.Contains(item, "/") {
			match.IPCIDRs = append(match.IPCIDRs, item)
			continue
		}
		if strings.HasPrefix(item, "geosite:") {
			match.Domains = append(match.Domains, item)
			continue
		}
		match.DomainSuffixes = append(match.DomainSuffixes, strings.TrimPrefix(item, "*."))
	}
	action := model.RouteAction{Type: "block"}
	switch rule.Action {
	case "direct":
		action.Type = "direct"
	case "proxy":
		action.Type = "route"
		action.Target = rule.ActionValue
	}
	return compileCustomRouteRule(model.CustomRouteRule{Match: match, Action: action})
}

func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	outbound := xrayOutboundForAction(rule.Action)
	var compiled []M

	if len(rule.Match.Domains) > 0 || len(rule.Match.DomainSuffixes) > 0 {
		domains := make([]string, 0, len(rule.Match.Domains)+len(rule.Match.DomainSuffixes))
		for _, value := range rule.Match.Domains {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, value)
		}
		for _, value := range rule.Match.DomainSuffixes {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, "domain:"+value)
		}
		if len(domains) > 0 {
			compiled = append(compiled, M{
				"type":        "field",
				"domain":      domains,
				"outboundTag": outbound,
			})
		}
	}
	if len(rule.Match.IPCIDRs) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"ip":          copyStrings(rule.Match.IPCIDRs),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.Ports) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"port":        strings.Join(rule.Match.Ports, ","),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.Networks) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"network":     strings.Join(rule.Match.Networks, ","),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.SourceCIDRs) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"source":      copyStrings(rule.Match.SourceCIDRs),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.SourcePorts) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"sourcePort":  strings.Join(rule.Match.SourcePorts, ","),
			"outboundTag": outbound,
		})
	}
	return compiled
}

func xrayOutboundForAction(action model.RouteAction) string {
	switch action.Type {
	case "direct":
		return "direct"
	case "route":
		if action.Target != "" {
			return action.Target
		}
		return "block"
	default:
		return "block"
	}
}

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// sanitizeEmptyArrays recursively removes empty slices from a map.
// PHP encodes empty objects as [] instead of {}; xray-core rejects []
// for fields that expect struct types (e.g. sockopt, tlsSettings).
func sanitizeEmptyArrays(m map[string]interface{}) {
	for k, v := range m {
		switch val := v.(type) {
		case []interface{}:
			if len(val) == 0 {
				delete(m, k)
			}
		case map[string]interface{}:
			sanitizeEmptyArrays(val)
		}
	}
}

// extractECHServerKeys extracts the ECH private key from tls_settings.ech
// and converts it from PEM to base64 for xray-core's echServerKeys field.
func extractECHServerKeys(tlsSettings map[string]interface{}) string {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return ""
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return ""
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return ""
	}

	// Try inline key first, then key_path
	var pemData []byte
	if key, _ := echMap["key"].(string); key != "" {
		pemData = []byte(key)
	} else if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		data, err := os.ReadFile(keyPath)
		if err != nil {
			nlog.Core().Warn("ECH enabled but key_path read failed", "error", err)
			return ""
		}
		pemData = data
	} else {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
		return ""
	}

	return echPEMToBase64(pemData)
}

// normalizeRealityKey re-encodes an X25519 REALITY key as base64.RawURLEncoding
// (no padding, URL-safe alphabet). Accepts standard Base64, RawStd, RawURL, or
// URL-with-padding inputs. Unrecognized values are returned unchanged.
func normalizeRealityKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}

	// Prefer RawURL (what Xray expects)
	if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return base64.RawURLEncoding.EncodeToString(decoded)
	}
	// Standard Base64 (with padding, +/)
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return base64.RawURLEncoding.EncodeToString(decoded)
	}
	// URL-safe with padding
	if decoded, err := base64.URLEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return base64.RawURLEncoding.EncodeToString(decoded)
	}
	// Raw standard (no padding, +/)
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return base64.RawURLEncoding.EncodeToString(decoded)
	}

	return raw
}

// normalizeSS2022Key ensures a SS2022 server/user key is valid base64 that
// decodes to exactly keySize bytes. If the input is already valid base64
// with the right decoded length, it is returned as-is. Otherwise the raw
// bytes are base64-encoded.
func normalizeSS2022Key(raw string, keySize int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}

	// Try decoding as base64.
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err == nil && len(decoded) == keySize {
		return raw // already valid base64 with correct decoded length
	}

	// Hex-encoded key? (2*keySize hex chars)
	if len(raw) == keySize*2 {
		hexDecoded, hexErr := hex.DecodeString(raw)
		if hexErr == nil && len(hexDecoded) == keySize {
			return base64.StdEncoding.EncodeToString(hexDecoded)
		}
	}

	// Raw bytes -> base64 encode, truncate or zero-pad to keySize.
	buf := make([]byte, keySize)
	copy(buf, raw)
	return base64.StdEncoding.EncodeToString(buf)
}

// echPEMToBase64 parses an "ECH KEYS" PEM block and returns base64 of the raw bytes.
// If the input is not valid PEM or has the wrong type, it returns empty string.
func echPEMToBase64(data []byte) string {
	trimmed := strings.TrimSpace(string(data))
	if !strings.Contains(trimmed, "-----") {
		// Assume already raw base64
		return trimmed
	}
	block, _ := pem.Decode(data)
	if block == nil {
		nlog.Core().Warn("ECH key: invalid PEM data")
		return ""
	}
	if block.Type != "ECH KEYS" {
		nlog.Core().Warn("ECH key: unexpected PEM type", "expected", "ECH KEYS", "got", block.Type)
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}

func buildTUIC(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	// TUIC v5: uuid + password; Fboard uses user UUID for both.
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"uuid":     u.UUID,
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	settings := M{"clients": clients}
	if nc.CongestionControl != "" {
		settings["congestion_control"] = nc.CongestionControl
	}
	base["settings"] = settings

	// TUIC runs over its own QUIC transport (UDP), similar to hysteria.
	ss := M{
		"network": "tuic",
		"tuicSettings": M{
			"congestionControl": nc.CongestionControl,
			"authTimeoutMs":     3000,
			"maxIdleTimeoutMs":  15000,
		},
	}
	if tc.HasCert() {
		ss["security"] = "tls"
		tlsCert := M{
			"certificate": []string{string(tc.CertPEM)},
			"key":         []string{string(tc.KeyPEM)},
		}
		alpn := []string{"h3"}
		if nc.TLSSettings != nil {
			if v, ok := nc.TLSSettings["alpn"]; ok {
				switch a := v.(type) {
				case []interface{}:
					alpn = alpn[:0]
					for _, item := range a {
						alpn = append(alpn, fmt.Sprintf("%v", item))
					}
				case []string:
					alpn = a
				}
			}
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
				ss["tlsSettings"] = M{
					"certificates": []M{tlsCert},
					"alpn":         alpn,
					"serverName":   sn,
				}
			}
		}
		if _, ok := ss["tlsSettings"]; !ok {
			ss["tlsSettings"] = M{
				"certificates": []M{tlsCert},
				"alpn":         alpn,
			}
		}
	} else {
		nlog.Core().Warn("tuic requires TLS certificate; configure cert_mode (self, file, http, dns, or content)")
	}
	base["streamSettings"] = ss
	return base
}

func buildAnyTLS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}
	if nc.PaddingScheme != "" {
		base["settings"].(M)["padding_scheme"] = nc.PaddingScheme
	}
	// AnyTLS always runs over TLS. Panel anytls config exposes
	// server_name/tls_settings but often omits top-level tls=1.
	if nc.TLS == 0 {
		nc.TLS = 1
	}
	applyStreamSettings(base, nc, tc)
	ss, _ := base["streamSettings"].(M)
	if security, ok := ss["security"].(string); !ok || (security != "tls" && security != "reality") {
		if !tc.HasCert() {
			nlog.Core().Warn("anytls requires TLS certificate; configure cert_mode (self, file, http, dns, or content)")
		}
		nc.TLS = 1
		applyStreamSettings(base, nc, tc)
	}
	// 为 anytls 监听启用 TCP keepalive（协议兼容：只影响本地连接保活，
	// 不改变 anytls 帧格式）。system_listener 默认禁用 keepalive，客户端
	// 异常断线（无 FIN/RST）时半开连接会长期残留并计入在线设备数；这里
	// 补默认值，面板显式配置时保留原值。
	ensureAnyTLSKeepAlive(base)
	return base
}

// ensureAnyTLSKeepAlive 给 anytls inbound 的 sockopt 补 TCP keepalive 默认值。
// 与协议内容无关：只影响服务端监听 socket 对已 accept 连接的保活探测。
func ensureAnyTLSKeepAlive(base M) {
	ss, ok := base["streamSettings"].(M)
	if !ok || ss == nil {
		return
	}
	sockopt, _ := ss["sockopt"].(M)
	if sockopt == nil {
		sockopt = M{}
		ss["sockopt"] = sockopt
	}
	if _, exists := sockopt["tcpKeepAliveIdle"]; !exists {
		sockopt["tcpKeepAliveIdle"] = 60
	}
	if _, exists := sockopt["tcpKeepAliveInterval"]; !exists {
		sockopt["tcpKeepAliveInterval"] = 15
	}
}

func buildSnell(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"user_key": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	version := nc.SnellVersion
	if version == 0 {
		version = 5
	}
	settings := M{
		"clients":   clients,
		"version":   version,
		"psk":       nc.SnellPSK,
		"obfs_mode": nc.SnellObfs,
		"v6_mode":   nc.SnellV6Mode,
	}
	base["settings"] = settings
	// Snell is a plaintext TCP protocol; it does not use stream TLS.
	base["streamSettings"] = M{"sockopt": M{"reusePort": true}}
	return base
}

func buildNaive(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{"accounts": accounts}
	if nc.TLS == 1 {
		applyStreamSettings(base, nc, tc)
	}
	return base
}

func buildMieru(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	// Official mieru uses username+password; Fboard uses UUID for both.
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"name":     u.UUID,
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	settings := M{"clients": clients}
	transport := nc.Transport
	if transport == "" {
		transport = "TCP"
	}
	settings["transport"] = transport
	if nc.TrafficPattern != "" {
		settings["traffic_pattern"] = nc.TrafficPattern
	}
	if nc.Multiplexing != "" {
		settings["multiplexing"] = nc.Multiplexing
	}
	base["settings"] = settings
	// Official mieru transport owns the listen socket.
	base["streamSettings"] = M{
		"network": "mieru",
		"mieruSettings": M{
			"transport":      transport,
			"trafficPattern": nc.TrafficPattern,
			"multiplexing":   nc.Multiplexing,
		},
	}
	return base
}

func buildShadowQUIC(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	// ShadowQUIC authenticates via JLS username/password; Fboard uses UUID for both.
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"username": u.UUID,
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	settings := M{"clients": clients}
	if nc.CongestionControl != "" {
		settings["congestion_control"] = nc.CongestionControl
	}
	base["settings"] = settings

	// Self-signed TLS is generated inside the transport; no real cert required.
	// jls_upstream is mandatory for camouflage fallback.
	sqSettings := M{
		"jlsUpstream": nc.JLSUpstream,
		"zeroRtt":     nc.ZeroRTT,
	}
	if nc.ServerName != "" {
		sqSettings["serverName"] = nc.ServerName
	}
	if nc.CongestionControl != "" {
		sqSettings["congestionControl"] = nc.CongestionControl
	}
	if len(nc.ALPN) > 0 {
		sqSettings["alpn"] = nc.ALPN
	} else {
		sqSettings["alpn"] = []string{"h3"}
	}
	base["streamSettings"] = M{
		"network":            "shadowquic",
		"shadowquicSettings": sqSettings,
	}
	return base
}

func buildSudoku(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	// Server key = Master Public Key (from panel server_key).
	// Client private key is carried in UserSpec.UUID (panel writes available private key there for sudoku).
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"private_key": u.UUID,
			"password":    u.UUID,
			"email":       userEmail(u.ID),
		})
	}
	settings := M{
		"clients": clients,
		"key":     nc.ServerKey,
	}
	sc := nc.SudokuConfig
	if sc != nil {
		if sc.AEADMethod != "" {
			settings["aead_method"] = sc.AEADMethod
		}
		if sc.PaddingMin != nil {
			settings["padding_min"] = *sc.PaddingMin
		}
		if sc.PaddingMax != nil {
			settings["padding_max"] = *sc.PaddingMax
		}
		if sc.TableType != "" {
			settings["table_type"] = sc.TableType
		}
		if sc.EnablePureDownlink != nil {
			settings["enable_pure_downlink"] = *sc.EnablePureDownlink
		}
		if sc.CustomTable != "" {
			settings["custom_table"] = sc.CustomTable
		}
		if len(sc.CustomTables) > 0 {
			settings["custom_tables"] = sc.CustomTables
		}
		if sc.HandshakeTimeout != nil {
			settings["handshake_timeout"] = *sc.HandshakeTimeout
		}
		settings["disable_http_mask"] = sc.DisableHTTPMask
		if sc.HTTPMaskMode != "" {
			settings["http_mask_mode"] = sc.HTTPMaskMode
		}
		if sc.HTTPMaskTLS != nil {
			settings["http_mask_tls"] = *sc.HTTPMaskTLS
		}
		if sc.HTTPMaskHost != "" {
			settings["http_mask_host"] = sc.HTTPMaskHost
		}
		if sc.PathRoot != "" {
			settings["path_root"] = sc.PathRoot
		}
		if sc.Fallback != "" {
			settings["fallback"] = sc.Fallback
		}
		if sc.Multiplex != "" {
			settings["multiplex"] = sc.Multiplex
		}
	}
	base["settings"] = settings
	// Sudoku owns its own HTTPMask and speaks raw TCP under Xray: the inbound
	// must stay plaintext. The httpmask tls/host options are client-to-edge
	// concerns (e.g. mihomo dialing a Cloudflare-fronted domain with wss);
	// the origin behind the proxy always receives plaintext HTTP (CF Flexible
	// origin pull), and direct clients configured with tls:false are plaintext
	// too. Enabling outer stream TLS here (e.g. merely because the node holds
	// cert material for other protocols) would break every plaintext client
	// on this port, since one TCP port cannot serve both TLS and non-TLS.
	base["streamSettings"] = M{"network": "tcp"}
	return base
}

func buildTrustTunnel(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	// Fboard maps both username and password to the user UUID (same as
	// shadowquic/mieru); the proxy authenticates by password.
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"username": u.UUID,
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}
	// TrustTunnel always runs over TLS (spec mandates certificate
	// verification; self-signed is allowed with client skip_verification).
	nc.TLS = 1
	if nc.ServerName == "" {
		if nc.TrustTunnelHostname != "" {
			nc.ServerName = nc.TrustTunnelHostname
		} else if nc.Host != "" {
			nc.ServerName = nc.Host
		}
	}
	// Ensure H2 is negotiated (official clients default to HTTP/2);
	// http/1.1 stays as fallback for older clients.
	if nc.TLSSettings == nil {
		nc.TLSSettings = map[string]interface{}{"alpn": []string{"h2", "http/1.1"}}
	} else if _, ok := nc.TLSSettings["alpn"]; !ok {
		nc.TLSSettings["alpn"] = []string{"h2", "http/1.1"}
	}
	applyStreamSettings(base, nc, tc)
	if ss, ok := base["streamSettings"].(M); ok {
		if sec, ok := ss["security"].(string); !ok || sec != "tls" {
			nlog.Core().Warn("trusttunnel requires TLS certificate; configure cert_mode (self, file, http, dns, or content)")
		}
	}
	return base
}

func buildMasque(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	// Fboard maps both username and password to the user UUID (same as
	// shadowquic/mieru/trusttunnel); the proxy authenticates by password.
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"username": u.UUID,
			"password": u.UUID,
			"email":    userEmail(u.ID),
		})
	}
	settings := M{"clients": clients}
	if len(nc.MasqueAddresses) > 0 {
		settings["addresses"] = nc.MasqueAddresses
	}
	if len(nc.MasqueAdvertiseRoutes) > 0 {
		settings["advertise_routes"] = nc.MasqueAdvertiseRoutes
	}
	if nc.MasqueMTU > 0 {
		settings["mtu"] = nc.MasqueMTU
	}
	base["settings"] = settings
	// MASQUE serves its own QUIC+TLS from the endpoint ECDSA key (usque
	// pinning architecture): the certificate is self-signed by the
	// transport, so no cert_config TLS material is consumed here.
	// Sing-box clients must skip verification (insecure); usque/mihomo
	// clients pin the endpoint public key.
	masqueSettings := M{}
	if nc.MasquePath != "" {
		masqueSettings["path"] = nc.MasquePath
	}
	if strings.TrimSpace(nc.MasqueEndpointPrivateKey) != "" {
		masqueSettings["endpoint_key"] = nc.MasqueEndpointPrivateKey
	} else {
		nlog.Core().Warn("masque requires endpoint private key; configure masque_endpoint_private_key")
	}
	ss := M{
		"network":        "masque",
		"masqueSettings": masqueSettings,
	}
	// Preserve the base stream sockopt (reusePort).
	if old, ok := base["streamSettings"].(M); ok {
		if sockopt, ok := old["sockopt"]; ok {
			ss["sockopt"] = sockopt
		}
	}
	base["streamSettings"] = ss
	return base
}
