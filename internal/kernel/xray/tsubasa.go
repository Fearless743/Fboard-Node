package xray

// Tsubasa support. tsubasa is not an Xray proxy protocol: it is a VPN/UDP
// tunnel (an encrypted wire with FEC, multipath and drop-window shaping,
// optionally carrying raw IP packets over a TUN device). It therefore cannot be
// expressed as an Xray inbound. Instead the Xray adapter runs a native tsubasa
// relay service for nodes with protocol == "tsubasa" and routes Start/Stop/
// Reload/user-update/traffic calls to it.
//
// Per-user credentials: the panel derives a stable TSUBASA_PASSWORD per user
// (HMAC of user UUID + node + APP_KEY) and sends it as the user's `uuid` field
// (transform_node_user_uuid). The node derives the relay PSK with
// crypto.DerivePSK(credential) (Argon2id, same as upstream tsubasa) and registers
// one relay.Peer per panel user, named by the panel user ID so traffic, online
// sessions and outer peer IPs can be attributed per user.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/nlog"
	tcrypto "github.com/fearless743/fboard-node/internal/tsubasa/crypto"
	"github.com/fearless743/fboard-node/internal/tsubasa/netcfg"
	"github.com/fearless743/fboard-node/internal/tsubasa/relay"
	"github.com/fearless743/fboard-node/internal/tsubasa/tun"
)

const (
	tsubasaDefaultWireMTU = 1452
	tsubasaDefaultTunMTU  = 1380
	tsubasaDefaultIdle    = 120 * time.Second
)

// ─── PSK derivation cache ────────────────────────────────────────────────────

type tsubasaPSKEntry struct {
	ready chan struct{}
	psk   []byte
}

// tsubasaPSKCache derives credentials with Argon2id (64 MiB) at most once each
// and bounds concurrent derivations so a large user list does not spike memory.
type tsubasaPSKCache struct {
	mu      sync.Mutex
	entries map[string]*tsubasaPSKEntry
	sem     chan struct{}
}

func newTsubasaPSKCache(concurrency int) *tsubasaPSKCache {
	if concurrency < 1 {
		concurrency = 1
	}
	return &tsubasaPSKCache{
		entries: make(map[string]*tsubasaPSKEntry),
		sem:     make(chan struct{}, concurrency),
	}
}

var tsubasaPSKs = newTsubasaPSKCache(2)

func (c *tsubasaPSKCache) get(cred string) ([]byte, error) {
	if cred == "" {
		return nil, errors.New("tsubasa: empty user credential")
	}
	c.mu.Lock()
	if e, ok := c.entries[cred]; ok {
		c.mu.Unlock()
		<-e.ready
		return e.psk, nil
	}
	e := &tsubasaPSKEntry{ready: make(chan struct{})}
	c.entries[cred] = e
	c.mu.Unlock()

	c.sem <- struct{}{}
	e.psk = tcrypto.DerivePSK(cred)
	<-c.sem
	close(e.ready)
	return e.psk, nil
}

// ─── Config building ────────────────────────────────────────────────────────

// buildTsubasaRelayConfig converts a node spec + active user list into a
// tsubasa relay.Config. With no users it installs a refusing dummy peer so the
// config stays valid; the caller keeps the service idle (no listeners/TUN).
func buildTsubasaRelayConfig(nc *model.NodeSpec, users []model.UserSpec) (relay.Config, error) {
	if nc == nil {
		return relay.Config{}, errors.New("tsubasa: nil node config")
	}

	sorted := append([]model.UserSpec(nil), users...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	if len(sorted) > relay.MaxClients {
		return relay.Config{}, fmt.Errorf("tsubasa: %d users exceed max %d", len(sorted), relay.MaxClients)
	}
	seenIDs := make(map[int]bool, len(sorted))
	for _, u := range sorted {
		if u.ID <= 0 {
			return relay.Config{}, fmt.Errorf("tsubasa: invalid user id %d", u.ID)
		}
		if seenIDs[u.ID] {
			return relay.Config{}, fmt.Errorf("tsubasa: duplicate user id %d", u.ID)
		}
		seenIDs[u.ID] = true
	}

	var peers []relay.Peer
	if len(sorted) == 0 {
		dummy := make([]byte, 32)
		for i := range dummy {
			dummy[i] = byte(i*7 + 3)
		}
		peers = []relay.Peer{{Name: "disabled", PSK: dummy, Refuse: "no active users"}}
	} else {
		psks := make([][]byte, len(sorted))
		errs := make([]error, len(sorted))
		var wg sync.WaitGroup
		for i := range sorted {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				psks[i], errs[i] = tsubasaPSKs.get(sorted[i].UUID)
			}(i)
		}
		wg.Wait()
		for i := range sorted {
			if errs[i] != nil {
				return relay.Config{}, fmt.Errorf("tsubasa: user %d: %w", sorted[i].ID, errs[i])
			}
		}
		for i := range sorted {
			for j := 0; j < i; j++ {
				if bytes.Equal(psks[i], psks[j]) {
					return relay.Config{}, fmt.Errorf("tsubasa: users %d and %d share the same credential", sorted[j].ID, sorted[i].ID)
				}
			}
		}
		peers = make([]relay.Peer, len(sorted))
		for i, u := range sorted {
			peers[i] = relay.Peer{Name: strconv.Itoa(u.ID), PSK: psks[i]}
		}
	}

	mode := strings.ToLower(strings.TrimSpace(nc.TsubasaMode))
	if mode == "" {
		mode = "server"
	}
	switch mode {
	case "server", "tun":
	default:
		return relay.Config{}, fmt.Errorf("tsubasa: unsupported mode %q", nc.TsubasaMode)
	}
	if mode == "server" && strings.TrimSpace(nc.TsubasaUpstream) == "" {
		return relay.Config{}, errors.New("tsubasa: upstream is required in server mode")
	}

	win, err := relay.ParseWindowIPTotal(nc.TsubasaWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa window: %w", err)
	}
	policy, err := relay.ParsePolicy(nc.TsubasaPolicy)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa policy: %w", err)
	}
	mtu := nc.TsubasaMTU
	if mtu == 0 {
		mtu = tsubasaDefaultWireMTU
	}
	transport := strings.ToLower(strings.TrimSpace(nc.TsubasaTransport))
	if transport == "" {
		transport = "udp"
	}
	if mode == "tun" && transport == "auto" {
		return relay.Config{}, errors.New("tsubasa: transport=auto is only supported in server mode")
	}
	idle := tsubasaDefaultIdle
	if nc.TsubasaIdleSecs > 0 {
		idle = time.Duration(nc.TsubasaIdleSecs) * time.Second
	}
	gen := nc.TsubasaFECGen
	if gen == 0 {
		gen = 16
	}
	target := nc.TsubasaFECTarget
	if target <= 0 {
		target = 0.001
	}
	obfs := nc.TsubasaObfs
	obfsPrefix := strings.ToLower(strings.TrimSpace(nc.TsubasaObfsPrefix))
	if obfsPrefix == "" {
		if obfs {
			obfsPrefix = "tls"
		} else {
			obfsPrefix = "none"
		}
	}
	look := strings.ToLower(strings.TrimSpace(nc.TsubasaLook))
	if look == "none" {
		look = ""
	}
	if look != "" {
		// The look takes the obfuscation's place.
		obfs = false
	}
	workers := nc.TsubasaWorkers
	if workers < 1 {
		workers = 1
	}

	cfg := relay.Config{
		Peers:   peers,
		Win:     win,
		MaxWire: mtu,
		Policy:  policy,
		FEC: relay.FECConfig{
			Enabled:        nc.TsubasaFEC,
			MaxGen:         gen,
			MinRedundancy:  nc.TsubasaFECMin,
			ResidualTarget: target,
			HARQ:           nc.TsubasaHARQ,
		},
		CC:             nc.TsubasaCC,
		CCCompete:      nc.TsubasaCCCompete,
		Idle:           idle,
		Workers:        workers,
		Obfs:           obfs,
		ObfsPrefix:     obfsPrefix,
		Look:           look,
		LookTarget:     "",
		Transport:      transport,
		Reorder:        nc.TsubasaReorder,
		ClientToClient: nc.TsubasaClientToClient,
	}
	if look == "quic" {
		cfg.LookTarget = strings.TrimSpace(nc.TsubasaLookSite)
	}
	if err := cfg.Validate(); err != nil {
		return relay.Config{}, err
	}
	return cfg, nil
}

// ─── Runtime ────────────────────────────────────────────────────────────────

type tsubasaWire interface {
	ReadFromUDP(b []byte) (int, *net.UDPAddr, error)
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
	SetReadDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

// tsubasaService owns one running tsubasa server (UDP forwarding or TUN VPN).
type tsubasaService struct {
	cancel  context.CancelFunc
	done    chan struct{}
	servers []*relay.Server

	errMu sync.Mutex
	err   error
}

func (s *tsubasaService) stop() {
	if s == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.done != nil {
		<-s.done
	}
}

func (s *tsubasaService) Err() error {
	if s == nil {
		return nil
	}
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func startTsubasaRuntime(nc *model.NodeSpec, rc relay.Config) (*tsubasaService, error) {
	if nc == nil {
		return nil, errors.New("tsubasa: nil node config")
	}
	if nc.ServerPort <= 0 || nc.ServerPort > 65535 {
		return nil, fmt.Errorf("tsubasa: invalid server_port %d", nc.ServerPort)
	}
	mode := strings.ToLower(strings.TrimSpace(nc.TsubasaMode))
	if mode == "" {
		mode = "server"
	}
	transport := strings.ToLower(strings.TrimSpace(nc.TsubasaTransport))
	if transport == "" {
		transport = "udp"
	}
	host := strings.TrimSpace(nc.ListenIP)
	if host == "" {
		host = "0.0.0.0"
	}
	listenAddr := net.JoinHostPort(host, strconv.Itoa(nc.ServerPort))
	workers := nc.TsubasaWorkers
	if workers < 1 {
		workers = 1
	}

	type run struct {
		name string
		conn tsubasaWire
		srv  *relay.Server
	}
	var runs []run
	var cleanup func()
	closeAll := func() {
		for _, r := range runs {
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}
		if cleanup != nil {
			cleanup()
		}
	}

	switch mode {
	case "server":
		if strings.TrimSpace(nc.TsubasaUpstream) == "" {
			return nil, errors.New("tsubasa: upstream is required in server mode")
		}
		upstream, err := net.ResolveUDPAddr("udp", strings.TrimSpace(nc.TsubasaUpstream))
		if err != nil {
			return nil, fmt.Errorf("tsubasa: resolve upstream %q: %w", nc.TsubasaUpstream, err)
		}
		addUDP := func() error {
			conn, err := relay.ListenPorts(listenAddr, workers > 1)
			if err != nil {
				return err
			}
			c := rc
			c.Transport = "udp"
			srv := relay.NewServer(conn, upstream, c)
			runs = append(runs, run{name: "udp", conn: conn, srv: srv})
			return nil
		}
		addFakeTCP := func() error {
			conn, err := relay.ListenFakeTCP(listenAddr)
			if err != nil {
				return err
			}
			c := rc
			c.Transport = "faketcp"
			srv := relay.NewServer(conn, upstream, c)
			runs = append(runs, run{name: "faketcp", conn: conn, srv: srv})
			return nil
		}
		var listenErr error
		switch transport {
		case "udp":
			listenErr = addUDP()
		case "faketcp":
			listenErr = addFakeTCP()
		case "auto":
			if listenErr = addUDP(); listenErr == nil {
				listenErr = addFakeTCP()
			}
		default:
			listenErr = fmt.Errorf("tsubasa: invalid transport %q", transport)
		}
		if listenErr != nil {
			closeAll()
			return nil, listenErr
		}

	case "tun":
		if transport == "auto" {
			return nil, errors.New("tsubasa: transport=auto is only supported in server mode")
		}
		tunName := strings.TrimSpace(nc.TsubasaTunName)
		if tunName == "" {
			tunName = "ts0"
		}
		tunAddr := strings.TrimSpace(nc.TsubasaTunAddr)
		if tunAddr == "" {
			tunAddr = "10.9.0.1/24"
		}
		tunMTU := nc.TsubasaTunMTU
		if tunMTU <= 0 {
			tunMTU = tsubasaDefaultTunMTU
		}
		dev, err := tun.Open(tunName)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: open TUN %q (needs CAP_NET_ADMIN): %w", tunName, err)
		}
		if err := netcfg.SetupTun(dev.Name(), tunAddr, tunMTU); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("tsubasa: configure TUN: %w", err)
		}
		subnet, err := netcfg.TunSubnets(tunAddr)
		if err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("tsubasa: tun subnet: %w", err)
		}
		var revertGateway func()
		if nc.TsubasaGateway {
			revertGateway, err = netcfg.SetupGateway(subnet)
			if err != nil {
				_ = dev.Close()
				return nil, fmt.Errorf("tsubasa: gateway setup: %w", err)
			}
		}
		cleanup = func() {
			_ = dev.Close()
			if revertGateway != nil {
				revertGateway()
			}
		}
		addTun := func(t string) error {
			var conn tsubasaWire
			var err error
			if t == "udp" {
				conn, err = relay.ListenPorts(listenAddr, workers > 1)
			} else {
				conn, err = relay.ListenFakeTCP(listenAddr)
			}
			if err != nil {
				return err
			}
			c := rc
			c.Transport = t
			var srv *relay.Server
			if nc.TsubasaMulti {
				srv = relay.NewMultiTunServer(conn, dev, c)
			} else {
				srv = relay.NewTunServer(conn, dev, c)
			}
			runs = append(runs, run{name: t, conn: conn, srv: srv})
			return nil
		}
		switch transport {
		case "udp", "faketcp":
			err = addTun(transport)
		default:
			err = fmt.Errorf("tsubasa: invalid transport %q", transport)
		}
		if err != nil {
			closeAll()
			return nil, err
		}

	default:
		return nil, fmt.Errorf("tsubasa: unsupported mode %q", mode)
	}

	ctx, cancel := context.WithCancel(context.Background())
	svc := &tsubasaService{cancel: cancel, done: make(chan struct{})}
	for _, r := range runs {
		svc.servers = append(svc.servers, r.srv)
	}
	type result struct {
		name string
		err  error
	}
	results := make(chan result, len(runs))
	for _, r := range runs {
		r := r
		go func() {
			err := r.srv.Run(ctx)
			_ = r.conn.Close()
			results <- result{name: r.name, err: err}
		}()
	}
	go func() {
		defer close(svc.done)
		var firstErr error
		for range runs {
			res := <-results
			if res.err != nil && !errors.Is(res.err, context.Canceled) && ctx.Err() == nil {
				nlog.Core().Warn("tsubasa listener stopped", "listener", res.name, "error", res.err)
				if firstErr == nil {
					firstErr = res.err
				}
				cancel()
			}
		}
		if cleanup != nil {
			cleanup()
		}
		svc.errMu.Lock()
		svc.err = firstErr
		svc.errMu.Unlock()
	}()
	nlog.Core().Info("tsubasa listening", "mode", mode, "listen", listenAddr, "transport", transport, "servers", len(runs))
	return svc, nil
}

// snapshot returns cumulative per-user traffic, alive outer peer IPs and live
// session count summed across all listeners of this service.
func (s *tsubasaService) snapshot() (map[int][2]int64, map[int]map[string]bool, int) {
	traffic := make(map[int][2]int64)
	alive := make(map[int]map[string]bool)
	connCount := 0
	if s == nil {
		return traffic, alive, 0
	}
	for _, srv := range s.servers {
		for name, tr := range srv.Traffic() {
			uid, ok := parseTsubasaUID(name)
			if !ok {
				continue
			}
			cur := traffic[uid]
			cur[0] += int64(tr.Up)
			cur[1] += int64(tr.Down)
			traffic[uid] = cur
		}
		for name, n := range srv.Online() {
			if _, ok := parseTsubasaUID(name); ok {
				connCount += n
			}
		}
		for name, ips := range srv.PeerAddresses() {
			uid, ok := parseTsubasaUID(name)
			if !ok {
				continue
			}
			if alive[uid] == nil {
				alive[uid] = make(map[string]bool)
			}
			for _, ip := range ips {
				if ip != "" {
					alive[uid][ip] = true
				}
			}
		}
	}
	return traffic, alive, connCount
}

func parseTsubasaUID(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	id, err := strconv.Atoi(name)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// ─── Xray adapter hooks ─────────────────────────────────────────────────────

func (x *Xray) startTsubasa(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	relayCfg, err := buildTsubasaRelayConfig(nodeConfig, users)
	if err != nil {
		return err
	}

	// Stop previous tsubasa service and any xray instance BEFORE binding the
	// new TUN/listener so same-port / cross-protocol switches do not collide.
	x.mu.Lock()
	prevTsubasa := x.tsubasa
	prevInstance := x.instance
	prevLD := x.limitDispatcher
	x.tsubasa = nil
	x.instance = nil
	x.limitDispatcher = nil
	x.mu.Unlock()

	if prevTsubasa != nil {
		prevTsubasa.stop()
	}
	if prevInstance != nil {
		if prevLD != nil {
			drainConns(prevLD, drainTimeout)
		}
		closeOldSync(prevInstance, prevLD)
	}

	var svc *tsubasaService
	if len(users) == 0 {
		// Idle: no TUN/listener until the first user arrives.
		svc = &tsubasaService{cancel: func() {}, done: make(chan struct{})}
		close(svc.done)
	} else {
		svc, err = startTsubasaRuntime(nodeConfig, relayCfg)
		if err != nil {
			x.mu.Lock()
			x.running.Store(false)
			x.mu.Unlock()
			return err
		}
	}

	x.mu.Lock()
	x.tsubasa = svc
	x.instance = nil
	x.limitDispatcher = nil
	x.users = append([]model.UserSpec(nil), users...)
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.running.Store(true)
	x.mu.Unlock()

	nlog.Core().Info("tsubasa started", "users", len(users), "mode", nodeConfig.TsubasaMode, "listen", net.JoinHostPort(nodeConfig.ListenIP, strconv.Itoa(nodeConfig.ServerPort)))
	return nil
}
