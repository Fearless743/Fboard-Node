package faketcp

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"

	"github.com/fearless743/fboard-node/internal/xraycore/common"
	xerrors "github.com/fearless743/fboard-node/internal/xraycore/common/errors"
	xnet "github.com/fearless743/fboard-node/internal/xraycore/common/net"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet"
	core "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/firewall"
	kcpcfg "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/tunnel"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/stat"
)

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}

// clientPoolEntry lazily builds one shared FakeTCP+KCP client pool for a given
// server endpoint + settings combination.
type clientPoolEntry struct {
	once    sync.Once
	pool    *tunnel.ClientPool
	cleanup func()
	err     error
}

var (
	clientPoolsMu sync.Mutex
	clientPools   = make(map[string]*clientPoolEntry)
)

func getOrCreateClientPool(ctx context.Context, key string, cfg *kcpcfg.Config, serverIP netip.Addr, serverPort uint16) (*tunnel.ClientPool, error) {
	clientPoolsMu.Lock()
	entry := clientPools[key]
	if entry == nil {
		entry = &clientPoolEntry{}
		clientPools[key] = entry
	}
	clientPoolsMu.Unlock()

	entry.once.Do(func() {
		entry.pool, entry.cleanup, entry.err = newClientPool(ctx, cfg, serverIP, serverPort)
	})
	if entry.err != nil {
		clientPoolsMu.Lock()
		delete(clientPools, key)
		clientPoolsMu.Unlock()
	}
	return entry.pool, entry.err
}

func newClientPool(ctx context.Context, cfg *kcpcfg.Config, serverIP netip.Addr, serverPort uint16) (*tunnel.ClientPool, func(), error) {
	cleanupFW := setupClientFirewall(ctx, serverIP, serverPort, cfg)

	env, err := rawlink.DiscoverNetEnv(serverIP, cfg.Interface, cfg.LocalIP, cfg.GatewayMAC)
	if err != nil {
		cleanupFW()
		return nil, nil, xerrors.New("faketcp: network environment discovery failed").Base(err)
	}
	spec := rawlink.FilterSpec{
		IsServer: false,
		LocalIP:  env.LocalIP,
		RemoteIP: serverIP,
		Port:     serverPort,
	}
	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		cleanupFW()
		return nil, nil, xerrors.New("faketcp: open rawlink on ", env.InterfaceName, " failed").Base(err)
	}
	mux := core.NewClientMux(link, cfg.VerifyChecksumEnabled())

	tlsOpts := crypto.TLSOptions{
		Enabled:     cfg.TLS.Enabled,
		SNI:         cfg.TLS.SNI,
		ALPN:        cfg.TLS.ALPN,
		Fingerprint: cfg.TLS.Fingerprint,
		Cipher:      cfg.Cipher,
	}
	pool, err := tunnel.NewClientPool(func(dctx context.Context) (*core.ClientConn, error) {
		return core.DialClientOnMux(dctx, mux, core.ClientConfig{
			Env:               *env,
			ServerIP:          serverIP,
			ServerPort:        serverPort,
			PSK:               []byte(cfg.PSK),
			Cipher:            cfg.Cipher,
			TLS:               tlsOpts,
			VerifyChecksum:    cfg.VerifyChecksumEnabled(),
			KeepaliveInterval: cfg.KeepaliveInterval,
			HandshakeTimeout:  cfg.PendingTimeout,
		})
	}, cfg, nil)
	if err != nil {
		_ = mux.Close()
		_ = link.Close()
		cleanupFW()
		return nil, nil, xerrors.New("faketcp: init tunnel client pool failed").Base(err)
	}
	cleanup := func() {
		_ = pool.Close()
		_ = mux.Close()
		_ = link.Close()
		cleanupFW()
	}
	return pool, cleanup, nil
}

// Dial implements internet.dialFunc for the "faketcp" transport.
func Dial(ctx context.Context, dest xnet.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	if streamSettings == nil {
		return nil, xerrors.New("faketcp: missing stream settings")
	}
	protoCfg, ok := streamSettings.ProtocolSettings.(*Config)
	if !ok || protoCfg == nil {
		return nil, xerrors.New("faketcp: invalid transport settings")
	}
	cfg, err := parseSettings(protoCfg)
	if err != nil {
		return nil, err
	}
	if dest.Port.Value() == 0 {
		return nil, xerrors.New("faketcp: invalid destination port")
	}
	serverIP, err := resolveDestIP(ctx, dest.Address)
	if err != nil {
		return nil, xerrors.New("faketcp: resolve server address failed").Base(err)
	}
	serverPort := uint16(dest.Port.Value())
	cfg.Mode = "client"
	cfg.ServerAddr = joinHostPort(serverIP, serverPort)
	cfg.ApplyDefaults()
	if err := cfg.Validate("client"); err != nil {
		return nil, xerrors.New("faketcp: invalid client config").Base(err)
	}

	key := strings.TrimSpace(protoCfg.GetSettingsJson()) + "|" + cfg.ServerAddr
	pool, err := getOrCreateClientPool(ctx, key, cfg, serverIP, serverPort)
	if err != nil {
		return nil, err
	}
	conn, err := pool.OpenStream(ctx)
	if err != nil {
		return nil, xerrors.New("faketcp: open stream failed").Base(err)
	}
	return wrapStreamConn(conn, serverIP, 0), nil
}

func setupClientFirewall(ctx context.Context, serverIP netip.Addr, serverPort uint16, cfg *kcpcfg.Config) func() {
	if !cfg.AutoFirewallEnabled() {
		xerrors.LogWarning(ctx, "faketcp: auto_firewall is disabled; ensure OS RST-suppression rules are active for ", serverIP, ":", serverPort)
		return func() {}
	}
	mgr, err := firewall.NewManager(runtime.GOOS, "client", serverIP.String(), serverPort, cfg.ResolvedFirewallBackend(), nil)
	if err != nil {
		xerrors.LogWarning(ctx, "faketcp: client auto-firewall init failed (kernel RST packets may disrupt Fake-TCP): ", err)
		return func() {}
	}
	if err := mgr.Apply(); err != nil {
		xerrors.LogWarning(ctx, "faketcp: client auto-firewall apply failed (kernel RST packets may disrupt Fake-TCP): ", err)
		return func() {}
	}
	xerrors.LogInfo(ctx, "faketcp: applied client auto-firewall RST-suppression rules for ", net.JoinHostPort(serverIP.String(), itoa(int(serverPort))), " (backend=", mgr.Backend(), ")")
	return func() {
		if err := mgr.Cleanup(); err != nil {
			xerrors.LogWarning(ctx, "faketcp: client auto-firewall cleanup warning: ", err)
		}
	}
}

func itoa(v int) string {
	if v <= 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
