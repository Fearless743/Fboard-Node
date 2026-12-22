package faketcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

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
)

// Listener accepts smux streams over Fake-TCP+KCP and hands each stream to
// xray-core's inbound worker as a plain stat.Connection. Destination and user
// identity are carried by the inner proxy protocol (VLESS/VMess/Trojan/...).
type Listener struct {
	addConn internet.ConnHandler
	addr    net.Addr

	ctx    context.Context
	cancel context.CancelFunc

	srv     *tunnel.Server
	srvConn *core.ServerConn
	link    rawlink.RawLink
	cleanup func()

	closeOnce sync.Once
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, Listen))
}

// Listen implements internet.ListenFunc for the "faketcp" transport.
func Listen(ctx context.Context, address xnet.Address, port xnet.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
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

	listenIP, err := addressToNetip(address)
	if err != nil {
		return nil, xerrors.New("faketcp: invalid listen address").Base(err)
	}
	if port.Value() == 0 {
		return nil, xerrors.New("faketcp: port 0 is not supported")
	}
	listenPort := uint16(port.Value())
	cfg.Mode = "server"
	cfg.ListenAddr = joinHostPort(listenIP, listenPort)
	cfg.ApplyDefaults()
	if err := cfg.Validate("server"); err != nil {
		return nil, xerrors.New("faketcp: invalid server config").Base(err)
	}

	cleanupFW := setupServerFirewall(ctx, listenIP, listenPort, cfg)

	targetHint := netip.IPv4Unspecified()
	if listenIP.Is6() {
		targetHint = netip.IPv6Unspecified()
	}
	localIPOverride := cfg.LocalIP
	if localIPOverride == "" && !listenIP.IsUnspecified() {
		localIPOverride = listenIP.String()
	}
	env, err := rawlink.DiscoverNetEnv(targetHint, cfg.Interface, localIPOverride, "")
	if err != nil {
		cleanupFW()
		return nil, xerrors.New("faketcp: network environment discovery failed").Base(err)
	}
	dualStack := listenIP.Is6() && listenIP.IsUnspecified() && cfg.LocalIP == ""
	if !listenIP.IsUnspecified() {
		env.LocalIP = listenIP
	} else if dualStack {
		env.LocalIP = netip.IPv6Unspecified()
	}
	spec := rawlink.FilterSpec{
		IsServer:  true,
		DualStack: dualStack,
		LocalIP:   env.LocalIP,
		Port:      listenPort,
	}
	link, err := rawlink.OpenLive(env.InterfaceName, spec)
	if err != nil {
		cleanupFW()
		return nil, xerrors.New("faketcp: open rawlink on ", env.InterfaceName, " failed").Base(err)
	}

	fallbackAddr := ""
	if cfg.TLS.Enabled {
		fb := strings.TrimSpace(cfg.TLS.FallbackAddr)
		switch strings.ToLower(fb) {
		case "none", "off", "false":
			fallbackAddr = ""
		case "":
			if len(cfg.TLS.ServerNames) > 0 && strings.TrimSpace(cfg.TLS.ServerNames[0]) != "" {
				fallbackAddr = net.JoinHostPort(strings.TrimSpace(cfg.TLS.ServerNames[0]), "443")
			}
		default:
			if _, _, err := net.SplitHostPort(fb); err == nil {
				fallbackAddr = fb
			} else {
				fallbackAddr = net.JoinHostPort(fb, "443")
			}
		}
	}

	srvConn, err := core.ListenServer(link, core.ServerConfig{
		Env:        *env,
		ListenPort: listenPort,
		DualStack:  dualStack,
		PSK:        []byte(cfg.PSK),
		Cipher:     cfg.Cipher,
		TLS: crypto.TLSOptions{
			Enabled:     cfg.TLS.Enabled,
			ServerNames: cfg.TLS.ServerNames,
			Cipher:      cfg.Cipher,
		},
		FallbackAddr:   fallbackAddr,
		VerifyChecksum: cfg.VerifyChecksumEnabled(),
		PendingLimit:   cfg.PendingLimit,
		PendingTimeout: cfg.PendingTimeout,
		SessionTimeout: cfg.SessionTimeout,
	})
	if err != nil {
		_ = link.Close()
		cleanupFW()
		return nil, xerrors.New("faketcp: listen server failed").Base(err)
	}

	lctx, cancel := context.WithCancel(context.Background())
	tunSrv, err := tunnel.NewServer(srvConn, cfg, func(stream net.Conn) {
		handler(wrapStreamConn(stream, listenIP, int(listenPort)))
	})
	if err != nil {
		cancel()
		_ = srvConn.Close()
		_ = link.Close()
		cleanupFW()
		return nil, xerrors.New("faketcp: init tunnel server failed").Base(err)
	}
	tunSrv.SetFECLogger(func(format string, args ...any) {
		xerrors.LogInfo(ctx, "faketcp: "+fmt.Sprintf(format, args...))
	})

	l := &Listener{
		addConn: handler,
		addr:    &net.TCPAddr{IP: net.IP(listenIP.AsSlice()), Port: int(listenPort)},
		ctx:     lctx,
		cancel:  cancel,
		srv:     tunSrv,
		srvConn: srvConn,
		link:    link,
		cleanup: cleanupFW,
	}

	// Sample the real fallback site's TLS 1.3 ServerHello profile in the
	// background so active probes see a realistic certificate chain.
	if cfg.TLS.Enabled && fallbackAddr != "" {
		probeSNI := ""
		if len(cfg.TLS.ServerNames) > 0 {
			probeSNI = strings.TrimSpace(cfg.TLS.ServerNames[0])
		}
		alpn := append([]string(nil), cfg.TLS.ALPN...)
		go func() {
			probeCtx, pcancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer pcancel()
			profiles, err := crypto.ProbeSiteTLS(probeCtx, fallbackAddr, probeSNI, alpn, 3)
			if err != nil {
				xerrors.LogInfo(ctx, "faketcp: TLS ServerHello profile probe skipped (", fallbackAddr, "): ", err)
				return
			}
			srvConn.SetTLSFlights(profiles)
		}()
	}

	xerrors.LogInfo(ctx, "faketcp: listening on ", joinHostPort(listenIP, listenPort),
		" iface=", env.InterfaceName, " cipher=", cfg.Cipher, " tls=", cfg.TLS.Enabled,
		" kcp=", cfg.KCP.Mode, " mtu=", cfg.KCP.MTU)

	go func() {
		if err := tunSrv.Serve(lctx); err != nil {
			xerrors.LogWarning(ctx, "faketcp: tunnel server exited: ", err)
		}
	}()

	return l, nil
}

// Addr implements internet.Listener.
func (l *Listener) Addr() net.Addr { return l.addr }

// Close implements internet.Listener.
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		if l.cancel != nil {
			l.cancel()
		}
		if l.srv != nil {
			err = l.srv.Close()
		}
		if l.srvConn != nil {
			_ = l.srvConn.Close()
		}
		if l.link != nil {
			_ = l.link.Close()
		}
		if l.cleanup != nil {
			l.cleanup()
		}
	})
	return err
}

// setupServerFirewall installs RST-suppression rules and returns a cleanup
// callback. Failures are logged but non-fatal (matching kcp-over-tcp CLI).
func setupServerFirewall(ctx context.Context, listenIP netip.Addr, listenPort uint16, cfg *kcpcfg.Config) func() {
	if !cfg.AutoFirewallEnabled() {
		xerrors.LogWarning(ctx, "faketcp: auto_firewall is disabled; ensure OS RST-suppression rules are active for port ", listenPort)
		return func() {}
	}
	mgr, err := firewall.NewManager(runtime.GOOS, "server", listenIP.String(), listenPort, cfg.ResolvedFirewallBackend(), nil)
	if err != nil {
		xerrors.LogWarning(ctx, "faketcp: auto-firewall init failed (kernel RST packets may disrupt Fake-TCP): ", err)
		return func() {}
	}
	if err := mgr.Apply(); err != nil {
		xerrors.LogWarning(ctx, "faketcp: auto-firewall apply failed (kernel RST packets may disrupt Fake-TCP): ", err)
		return func() {}
	}
	xerrors.LogInfo(ctx, "faketcp: applied auto-firewall RST-suppression rules (backend=", mgr.Backend(), ")")
	return func() {
		if err := mgr.Cleanup(); err != nil {
			xerrors.LogWarning(ctx, "faketcp: auto-firewall cleanup warning: ", err)
		}
	}
}
