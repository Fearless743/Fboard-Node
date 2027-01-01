package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/common/protocol"
	"github.com/fearless743/fboard-node/internal/xraycore/common/uuid"
	xrayCore "github.com/fearless743/fboard-node/internal/xraycore/core"
	featurebandwidth "github.com/fearless743/fboard-node/internal/xraycore/features/bandwidth"
	"github.com/fearless743/fboard-node/internal/xraycore/features/inbound"
	"github.com/fearless743/fboard-node/internal/xraycore/features/stats"
	"github.com/fearless743/fboard-node/internal/xraycore/infra/conf/serial"
	xrayProxy "github.com/fearless743/fboard-node/internal/xraycore/proxy"
	anytlsproxy "github.com/fearless743/fboard-node/internal/xraycore/proxy/anytls"
	hysteriaAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/hysteria/account"
	masqueAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/masque/account"
	mieruAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/mieru/account"
	naiveAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/naive/account"
	sqAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/shadowquic/account"
	"github.com/fearless743/fboard-node/internal/xraycore/proxy/shadowsocks"
	ss2022 "github.com/fearless743/fboard-node/internal/xraycore/proxy/shadowsocks_2022"
	snellproxy "github.com/fearless743/fboard-node/internal/xraycore/proxy/snell"
	sudokuproxy "github.com/fearless743/fboard-node/internal/xraycore/proxy/sudoku"
	"github.com/fearless743/fboard-node/internal/xraycore/proxy/trojan"
	ttAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/trusttunnel/account"
	tuicAccount "github.com/fearless743/fboard-node/internal/xraycore/proxy/tuic/account"
	"github.com/fearless743/fboard-node/internal/xraycore/proxy/vless"
	"github.com/fearless743/fboard-node/internal/xraycore/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/fearless743/fboard-node/internal/xraycore/distro/all"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/kernel/geodata"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/nlog"
)

const (
	// drainTimeout is how long Stop waits for in-flight connections to finish
	// before hard-killing the instance. Skipped during hot-reload for speed.
	//
	// It must stay small: the daemon has to exit within the service manager's
	// stop window (OpenRC's default start-stop-daemon schedule is SIGTERM/5,
	// i.e. five seconds for the whole shutdown). A longer drain makes
	// `rc-service stop|restart` fail with "1 process refused to stop" and
	// breaks `fbctl upgrade` on Alpine.
	drainTimeout = 2 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg config.KernelConfig

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, and cumTraffic. Never held during slow I/O.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	tsubasa         *tsubasaService
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	nodeConfig      *model.NodeSpec
	tls             kernel.TLSCert
	protocol        string
	inboundTag      string
	lastKernelHash  string
	lastConfigHash  string
	cumTraffic      map[int][2]int64
	statKeyCache    map[int][2]string // userID → {uplink, downlink} counter keys
	speedLimitFunc  func(string) *rate.Limiter

	// reloadMode / reloadDrainTimeout control full-restart memory behavior.
	reloadMode         string
	reloadDrainTimeout time.Duration

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

func New(cfg config.KernelConfig) *Xray {
	mode, err := config.NormalizeReloadMode(cfg.ReloadMode)
	if err != nil {
		nlog.Core().Warn("xray: invalid kernel.reload_mode, using auto",
			"value", cfg.ReloadMode, "error", err)
		mode = config.ReloadModeAuto
	}
	drain, err := config.ParseReloadDrainTimeout(cfg.ReloadDrainTimeout)
	if err != nil {
		nlog.Core().Warn("xray: invalid kernel.reload_drain_timeout, using default",
			"value", cfg.ReloadDrainTimeout, "error", err,
			"default", config.DefaultReloadDrainTimeout.String())
		drain = config.DefaultReloadDrainTimeout
	}
	return &Xray{
		cfg:                cfg,
		cumTraffic:         make(map[int][2]int64),
		statKeyCache:       make(map[int][2]string),
		reloadMode:         mode,
		reloadDrainTimeout: drain,
	}
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       false,
	}
}

func (x *Xray) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "socks", "http",
		"tuic", "anytls", "naive", "mieru", "shadowquic", "sudoku", "trusttunnel", "masque", "snell",
		"tsubasa",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate protobuf config  (no lock, pure computation)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if strings.EqualFold(nodeConfig.Protocol, "tsubasa") {
		return x.startTsubasa(nodeConfig, users, tls)
	}
	// ── Phase 1: Build config (no shared state) ─────────────────────────
	x.ensureGeoData(nodeConfig)

	data, err := marshalConfig(x.cfg, nodeConfig, users, tls)
	if err != nil {
		return err
	}

	pbConfig, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse xray config: %w", err)
	}

	// Snapshot the running instance before replacing it. On memory-constrained
	// hosts ("auto" / "serial" reload mode) close the old instance first so two
	// full xray instances never coexist and double RSS.
	x.mu.Lock()
	oldInst := x.instance
	oldLDPrev := x.limitDispatcher
	oldNC, oldUsers, oldTLS := x.nodeConfig, x.users, x.tls
	x.mu.Unlock()

	serial := false
	if oldInst != nil {
		overlap, reason := x.shouldOverlapReload()
		serial = !overlap
		if serial {
			nlog.Core().Info("xray: serial reload — closing previous instance before start to limit peak memory",
				"reason", reason, "users", len(users))
			x.mu.Lock()
			if x.instance == oldInst {
				x.instance = nil
				x.limitDispatcher = nil
				x.running.Store(false)
			}
			x.mu.Unlock()
			closeOldSync(oldInst, oldLDPrev)
		}
	}

	restoreAfterSerial := func() {
		if !serial || oldNC == nil {
			return
		}
		nlog.Core().Warn("xray: start failed after serial close, restoring previous instance")
		if rbErr := x.Start(oldNC, oldUsers, oldTLS); rbErr != nil {
			nlog.Core().Error("xray: failed to restore previous instance after serial reload", "error", rbErr)
		}
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	inst, err := xrayCore.New(pbConfig)
	ld := globalLimitDispatcher.Load()
	xrayCreationMu.Unlock()
	if err != nil {
		restoreAfterSerial()
		return fmt.Errorf("create xray: %w", err)
	}

	// Cross-protocol switch: stop a running tsubasa service before the new
	// xray instance binds, so the same port is free. Built after Phase 1/2 so
	// a config/creation error leaves the old tsubasa service untouched.
	x.mu.Lock()
	prevTsubasa := x.tsubasa
	x.tsubasa = nil
	x.mu.Unlock()
	if prevTsubasa != nil {
		prevTsubasa.stop()
	}

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	if err := startWithTimeout(inst, startTimeout); err != nil {
		inst.Close()
		restoreAfterSerial()
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	old := x.instance
	oldLD := x.limitDispatcher
	// Carry fleet-wide device occupancy across the new dispatcher so a
	// kernel rebuild does not briefly disable multi-node limits.
	var globalSnap map[string]map[string]struct{}
	if oldLD != nil {
		globalSnap = oldLD.snapshotGlobalDevices()
	}
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	x.cumTraffic = make(map[int][2]int64)
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.lastConfigHash = kernel.ComputeHash(nodeConfig, nil)
	x.running.Store(true)
	x.mu.Unlock()

	if ld != nil && globalSnap != nil {
		ld.restoreGlobalDevices(globalSnap)
	}

	// ── Phase 5: Recycle old (background, bounded drain) ────────────────
	closeOld(old, oldLD, x.reloadDrainTimeout)

	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	return nil
}

// Reload updates dispatcher limits and handles configuration changes.
// If the node config and TLS material are unchanged, user changes are applied
// through the hitless UserManager delta path instead of rebuilding the whole
// xray instance. Otherwise (transport/TLS/port changes) it triggers a full
// restart, which honours kernel.reload_mode for peak-memory control.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	configHash := kernel.ComputeHash(nodeConfig, nil)

	x.mu.Lock()
	hasTsubasa := x.tsubasa != nil
	storedConfigHash := x.lastConfigHash
	running := x.instance != nil
	x.mu.Unlock()

	if hasTsubasa {
		// Tsubasa runtime rebuilds on user changes; keep the previous
		// config+users hash behavior for it.
		newHash := kernel.ComputeHash(nodeConfig, users)
		x.mu.Lock()
		same := x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
		if same {
			x.users = users
			x.mu.Unlock()
			nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
			return nil
		}
		x.mu.Unlock()
		nlog.Core().Info("xray: configuration changed, performing full restart")
		return x.Start(nodeConfig, users, tls)
	}

	sameConfig := running && storedConfigHash != "" && storedConfigHash == configHash && tlsEqual(x.tls, tls)
	if sameConfig {
		// Config unchanged: apply users/limits via hitless UserManager delta.
		added, removed, err := x.UpdateUsers(users)
		if err == nil {
			nlog.Core().Debug("xray: config unchanged, users updated in place",
				"added", added, "removed", removed)
			return nil
		}
		nlog.Core().Debug("xray: in-place user update failed during reload, restarting", "error", err)
	}

	nlog.Core().Info("xray: configuration changed, performing full restart")
	return x.Start(nodeConfig, users, tls)
}

// Stop gracefully shuts down the kernel, draining active connections first.
func (x *Xray) Stop() {
	x.running.Store(false)

	x.mu.Lock()
	inst := x.instance
	ld := x.limitDispatcher
	ts := x.tsubasa
	x.instance = nil
	x.limitDispatcher = nil
	x.tsubasa = nil
	x.mu.Unlock()

	if ts != nil {
		ts.stop()
	}
	if ld != nil {
		drainConns(ld, drainTimeout)
	}
	// Shut the old instance down synchronously so transport resources (raw
	// sockets, firewall rules, listeners) are released before Stop returns and
	// the process exits.
	closeOldSync(inst, ld)
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. The dispatcher intentionally no longer wraps transport links,
// so traffic accounting must come from xray-core itself.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	if !x.running.Load() {
		return nil, nil, 0, nil
	}

	x.mu.Lock()
	ts := x.tsubasa
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ts != nil {
		traffic, aliveIPs, connCount = ts.snapshot()
		return traffic, aliveIPs, connCount, nil
	}

	// No active connections means no stats counter can advance and no alive
	// IP can exist. Skip both the expensive counter reads (GetCounter/Set(0))
	// and the dispatcher state snapshot, but still return a copy of the
	// cumulative traffic: tracker.Process uses it to keep lastSeen intact.
	// Returning nil here would make its periodic purge drop every user and
	// cause a one-time duplicate of all historical traffic on reconnect.
	// A connection racing in right now is simply observed on the next tick
	// (alive IPs are advisory reporting data; device limits are enforced at
	// dispatch, so this has no admission-control impact).
	if ld != nil && ld.connCount.Load() == 0 {
		x.mu.Lock()
		// Only emit counters for users that are still in the active user set.
		// Returning stale x.cumTraffic entries for removed users makes the
		// tracker treat their old cumulative bytes as a brand-new delta every
		// time lastSeen is purged (ghost traffic for expired/deleted users).
		traffic = make(map[int][2]int64, len(x.users))
		for _, u := range x.users {
			if cum, ok := x.cumTraffic[u.ID]; ok && (cum[0] > 0 || cum[1] > 0) {
				traffic[u.ID] = cum
			}
		}
		x.mu.Unlock()
		return traffic, nil, 0, nil
	}

	if ld != nil {
		aliveIPs, connCount = ld.GetConnectionState()
	}

	x.mu.Lock()
	traffic, err = x.aggregateStats()
	x.mu.Unlock()
	if err != nil {
		return nil, nil, 0, err
	}
	return traffic, aliveIPs, connCount, nil
}

func (x *Xray) CloseConnection(_ context.Context, _ string) error {
	// No-op: xray doesn't support force-closing individual connections.
	// User removal goes through RemoveUsers which removes the inbound user.
	return nil
}

func (x *Xray) CloseUserConnections(_ context.Context, uuid string) error {
	if uuid == "" {
		return nil
	}
	x.mu.Lock()
	ld := x.limitDispatcher
	uid := 0
	for _, u := range x.users {
		if u.UUID == uuid {
			uid = u.ID
			break
		}
	}
	x.mu.Unlock()
	if ld == nil {
		return nil
	}
	if uid > 0 {
		ld.CloseUserConnectionsByID(uid)
	} else {
		ld.CloseUserConnectionsByUUID(uuid)
	}
	return nil
}

// SetSpeedLimitFunc wires xray's patched bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.speedLimitFunc = fn
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

// SetDeviceLimitFunc is a no-op for xray — device limits are already
// gate-kept by LimitDispatcher.checkDeviceLimit at Dispatch time.
func (x *Xray) SetDeviceLimitFunc(_ func(string) (int, bool)) {}

// UpdateGlobalDevices merges the panel's fleet-wide device snapshot into the
// LimitDispatcher so multi-node device limits can be enforced locally.
func (x *Xray) UpdateGlobalDevices(users map[int][]string) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}
	ld.UpdateGlobalDevices(users)
}

// ClearGlobalDevices drops the remote device snapshot (e.g. on WS disconnect).
func (x *Xray) ClearGlobalDevices() {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}
	ld.ClearGlobalDevices()
}

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.tsubasa != nil {
		userMap := make(map[int]model.UserSpec, len(x.users))
		for _, u := range x.users {
			userMap[u.ID] = u
		}
		toAdd := 0
		for _, u := range users {
			old, exists := userMap[u.ID]
			if !exists || old.UUID != u.UUID {
				toAdd++
			}
			userMap[u.ID] = u
		}
		merged := make([]model.UserSpec, 0, len(userMap))
		for _, u := range userMap {
			merged = append(merged, u)
		}
		if toAdd == 0 {
			x.users = merged
			x.mu.Unlock()
			return 0, nil
		}
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		if err := x.Start(nc, merged, t); err != nil {
			return 0, err
		}
		return toAdd, nil
	}
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	// Same ID with a changed UUID must re-add the kernel credential (and drop
	// the old one) — limits-only updates leave the account email in place.
	userMap := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		userMap[u.ID] = u
	}
	var toAdd []model.UserSpec
	var toReplaceOld []model.UserSpec
	for _, u := range users {
		if old, exists := userMap[u.ID]; !exists {
			toAdd = append(toAdd, u)
		} else if old.UUID != u.UUID {
			toAdd = append(toAdd, u)
			toReplaceOld = append(toReplaceOld, old)
		}
		userMap[u.ID] = u // always overwrite properties
	}
	merged := make([]model.UserSpec, 0, len(userMap))
	for _, u := range userMap {
		merged = append(merged, u)
	}

	if len(toAdd) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.users = merged
		x.mu.Unlock()
		x.updateDispatcherLimits(merged)
		x.updateBandwidthLimits(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.Start(nc, merged, t); err != nil {
			return 0, err
		}
		return len(toAdd), nil
	}

	proto := x.protocol
	nc := x.nodeConfig
	ld := x.limitDispatcher
	x.mu.Unlock()

	ctx := context.Background()
	// Drop old credentials before re-adding when UUID changed for same ID.
	for _, u := range toReplaceOld {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser before UUID replace skipped", "user", u.ID, "error", err)
		}
	}
	if ld != nil {
		for _, u := range toReplaceOld {
			ld.CloseUserConnectionsByID(u.ID)
		}
	}
	added := 0
	for _, u := range toAdd {
		mu, err := toMemoryUser(proto, nc, u)
		if err != nil {
			nlog.Core().Warn("xray: skip user, cannot build account", "user", u.ID, "error", err)
			continue
		}
		if err := um.AddUser(ctx, mu); err != nil {
			nlog.Core().Warn("xray: AddUser failed", "user", u.ID, "error", err)
			continue
		}
		added++
	}

	// Update bookkeeping with full merged list (new users + updated properties).
	x.mu.Lock()
	x.users = merged
	x.mu.Unlock()
	x.updateDispatcherLimits(merged)
	x.updateBandwidthLimits(merged)

	nlog.Core().Info("xray: users added via UserManager", "added", added, "total", len(merged))
	return added, nil
}

// RemoveUsers removes users from the running kernel via xray's UserManager API
// and interrupts their active links so removed users cannot keep using
// already-established connections.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.tsubasa != nil {
		removeSet := make(map[int]struct{}, len(users))
		for _, u := range users {
			removeSet[u.ID] = struct{}{}
		}
		var kept []model.UserSpec
		removed := 0
		for _, u := range x.users {
			if _, rm := removeSet[u.ID]; rm {
				removed++
			} else {
				kept = append(kept, u)
			}
		}
		if removed == 0 {
			x.mu.Unlock()
			return 0, nil
		}
		if len(kept) == 0 {
			x.mu.Unlock()
			return 0, fmt.Errorf("refusing to remove all users via RemoveUsers; caller must stop explicitly")
		}
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		if err := x.Start(nc, kept, t); err != nil {
			return 0, err
		}
		return removed, nil
	}
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	var removedUsers []model.UserSpec
	removed := 0
	for _, u := range x.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
			removedUsers = append(removedUsers, u)
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	if len(kept) == 0 {
		x.mu.Unlock()
		// Never stop the kernel as a side effect of a user update. Callers must
		// use Stop() explicitly after confirming an intentional empty state.
		return 0, fmt.Errorf("refusing to remove all users via RemoveUsers; caller must stop explicitly")
	}

	um, err := x.getUserManager()
	if err != nil {
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.Start(nc, kept, t); err != nil {
			return 0, err
		}
		return removed, nil
	}
	ld := x.limitDispatcher
	x.mu.Unlock()

	ctx := context.Background()
	actualRemoved := 0
	for _, u := range users {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser skipped", "user", u.ID, "error", err)
			continue
		}
		actualRemoved++
	}

	removedIDs := make([]int, 0, len(removedUsers))
	for _, u := range removedUsers {
		removedIDs = append(removedIDs, u.ID)
	}
	x.mu.Lock()
	x.users = kept
	x.purgeUserTrafficLocked(removedIDs)
	x.mu.Unlock()
	x.updateDispatcherLimits(kept)
	// Interrupt active links of removed users after the admission map has been
	// refreshed so mux/persistent sessions cannot open new streams either.
	if ld != nil {
		for _, u := range removedUsers {
			ld.CloseUserConnectionsByID(u.ID)
		}
	}
	x.updateBandwidthLimits(kept)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(kept))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.mu.Lock()
	if x.tsubasa != nil {
		if len(users) == 0 {
			x.mu.Unlock()
			return 0, 0, fmt.Errorf("refusing to apply empty user set via UpdateUsers; caller must stop explicitly")
		}
		toAdd, toRemove := kernel.UserDiff(x.users, users)
		added, removed = len(toAdd), len(toRemove)
		if added == 0 && removed == 0 {
			x.users = append([]model.UserSpec(nil), users...)
			x.mu.Unlock()
			return 0, 0, nil
		}
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		if err = x.Start(nc, users, t); err != nil {
			return 0, 0, err
		}
		return added, removed, nil
	}
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	if len(users) == 0 {
		x.mu.Unlock()
		// Empty user sets must go through an explicit Stop() so a transient
		// panel response can never tear down a healthy inbound.
		return 0, 0, fmt.Errorf("refusing to apply empty user set via UpdateUsers; caller must stop explicitly")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.users = users
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.Start(nc, users, t); err != nil {
			return 0, 0, err
		}
		return
	}

	proto := x.protocol
	nc := x.nodeConfig
	ld := x.limitDispatcher
	x.mu.Unlock()

	ctx := context.Background()

	// Remove first, then add (order matters for UUID changes on same ID)
	for _, u := range toRemove {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser skipped in UpdateUsers", "user", u.ID, "error", err)
		}
	}
	if ld != nil {
		for _, u := range toRemove {
			ld.CloseUserConnectionsByID(u.ID)
		}
	}
	for _, u := range toAdd {
		mu, err := toMemoryUser(proto, nc, u)
		if err != nil {
			nlog.Core().Warn("xray: skip user in UpdateUsers", "user", u.ID, "error", err)
			continue
		}
		if err := um.AddUser(ctx, mu); err != nil {
			nlog.Core().Warn("xray: AddUser failed in UpdateUsers", "user", u.ID, "error", err)
		}
	}

	removedIDs := make([]int, 0, len(toRemove))
	for _, u := range toRemove {
		removedIDs = append(removedIDs, u.ID)
	}
	x.mu.Lock()
	x.users = users
	x.purgeUserTrafficLocked(removedIDs)
	x.mu.Unlock()
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray: users updated via UserManager", "added", added, "removed", removed, "total", len(users))
	return
}

var _ kernel.Kernel = (*Xray)(nil)

// ─── Internal helpers ───────────────────────────────────────────────────────

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
// SupportsHitlessUsers reports whether the running inbound supports atomic
// add/remove of users. When false, user-set changes fall back to a kernel
// restart and may briefly interrupt connections.
func (x *Xray) SupportsHitlessUsers() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.instance == nil {
		return false
	}
	_, err := x.getUserManager()
	return err == nil
}

func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if strings.HasPrefix(nc.Cipher, "2022-blake3-") {
			// 2022-blake3 multi-user mode
			mu.Account = &ss2022.MemoryAccount{Key: u.UUID}
		} else {
			// Traditional SS — build via getCipher path
			ct := parseCipherType(nc.Cipher)
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	case "tuic":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse tuic UUID: %w", err)
		}
		mu.Account = &tuicAccount.MemoryAccount{UUID: id, Password: u.UUID}

	case "hysteria":
		// Hy2 multi-user auth is the panel user UUID (same as inbound clients[].auth).
		mu.Account = &hysteriaAccount.MemoryAccount{Auth: u.UUID}

	case "anytls":
		mu.Account = &anytlsproxy.MemoryAccount{Password: u.UUID}

	case "naive":
		mu.Account = &naiveAccount.MemoryAccount{Password: u.UUID}

	case "mieru":
		mu.Account = &mieruAccount.MemoryAccount{Name: u.UUID, Password: u.UUID}

	case "shadowquic":
		mu.Account = &sqAccount.MemoryAccount{Name: u.UUID, Password: u.UUID}

	case "sudoku":
		// UUID field carries Available Private Key hex for sudoku nodes.
		hash, err := sudokuproxy.UserHashFromPrivateKeyHex(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("sudoku user hash: %w", err)
		}
		mu.Account = &sudokuproxy.MemoryAccount{PrivateKey: u.UUID, UserHash: hash}

	case "trusttunnel":
		// Username and password are both the user UUID (panel convention);
		// the proxy authenticates by password.
		mu.Account = &ttAccount.MemoryAccount{Username: u.UUID, Password: u.UUID}

	case "masque":
		// Same UUID convention; the transport hub authenticates by password.
		mu.Account = &masqueAccount.MemoryAccount{Username: u.UUID, Password: u.UUID}

	case "snell":
		// Panel user UUID carries the derived Snell client id (user key).
		mu.Account = &snellproxy.MemoryAccount{UserKey: u.UUID}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name string to the xray CipherType enum.
func parseCipherType(cipher string) shadowsocks.CipherType {
	switch cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	case "none", "plain":
		return shadowsocks.CipherType_NONE
	default:
		return shadowsocks.CipherType_AES_256_GCM
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

// ensureGeoData downloads geo databases when routes reference geoip/geosite.
func (x *Xray) ensureGeoData(nc *model.NodeSpec) {
	needIP, needSite := kernel.NeedsGeoIP(nc.Routes), kernel.NeedsGeoSite(nc.Routes)
	if !needIP && !needSite {
		return
	}
	dir := x.cfg.GeoDataDir
	if err := geodata.Ensure(dir, needIP, needSite); err != nil {
		nlog.Core().Warn("geo database unavailable", "error", err)
	}
	os.Setenv("XRAY_LOCATION_ASSET", dir)
}

// marshalConfig builds the xray JSON config and returns the raw bytes.
func marshalConfig(cfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) ([]byte, error) {
	if err := validateCustomLimits(cfg, nc); err != nil {
		return nil, err
	}
	cfgMap := buildConfig(cfg, nc, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout runs instance.Start() with a bounded deadline.
func startWithTimeout(inst *xrayCore.Instance, timeout time.Duration) error {
	done := make(chan error, 1)
	startExited := make(chan struct{})
	go func() {
		defer close(startExited)
		defer func() {
			if r := recover(); r != nil {
				nlog.Core().Error("xray: instance start panicked",
					"panic", fmt.Sprint(r),
					"stack", string(debug.Stack()),
				)
				done <- fmt.Errorf("start xray panicked: %v", r)
			}
		}()
		done <- inst.Start()
	}()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		go inst.Close()
		// 等 Start goroutine 真正退出后再返回，避免 Close 与仍在运行的 Start
		// 并发操作内核导致内部竞态或半启动状态。
		select {
		case <-startExited:
		case <-time.After(5 * time.Second):
			nlog.Core().Warn("xray: start goroutine did not exit after Close")
		}
		return fmt.Errorf("start xray: timeout after %v", timeout)
	}
}

// closeOld shuts down a previously running instance and its dispatcher.
// Recycling happens in a background goroutine to prevent the main thread
// from blocking on slow connection draining, enabling "hitless" reload.
// timeout bounds how long old connections may finish draining (0 = close now).
func closeOld(inst *xrayCore.Instance, ld *LimitDispatcher, timeout time.Duration) {
	if inst == nil {
		return
	}
	go func() {
		// 1. Drain connections gracefully (best effort, bounded by config).
		if ld != nil && timeout > 0 {
			drainConns(ld, timeout)
		}
		closeOldSync(inst, ld)
	}()
}

// closeOldSync closes an old instance in the calling goroutine. Used by Stop
// so listeners and transport cleanup finish before the process exits.
func closeOldSync(inst *xrayCore.Instance, ld *LimitDispatcher) {
	if inst == nil {
		return
	}
	// Never let a recycle failure (or a panic in xray teardown) crash the
	// process: other panel instances' kernels keep running here.
	defer func() {
		if r := recover(); r != nil {
			nlog.Core().Error("xray: old instance recycle panicked",
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
		}
	}()
	inst.Close()
	if ld != nil {
		ld.ResetConns()
	}
	nlog.Core().Debug("xray: old instance recycled")
}

// drainConns waits up to timeout for the dispatcher's active connections to
// reach zero. Used during graceful Stop and bounded old-instance recycling.
func drainConns(ld *LimitDispatcher, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ld.connCount.Load() == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// statKeys returns cached counter keys for a user. Building these strings on
// every poll is O(users) allocations; cache them once per user instead.
// Must be called with x.mu held.
func (x *Xray) statKeys(userID int) [2]string {
	if keys, ok := x.statKeyCache[userID]; ok {
		return keys
	}
	email := userEmail(userID)
	keys := [2]string{
		"user>>>" + email + ">>>traffic>>>uplink",
		"user>>>" + email + ">>>traffic>>>downlink",
	}
	x.statKeyCache[userID] = keys
	return keys
}

// purgeUserTrafficLocked removes a deleted user's traffic bookkeeping and
// zeroes its xray stats counters. Keeping stale cumTraffic entries around
// caused the idle fast-path to keep returning removed users, which the tracker
// then re-reported as fresh traffic whenever its lastSeen map was purged.
// Must be called with x.mu held.
func (x *Xray) purgeUserTrafficLocked(userIDs []int) {
	if len(userIDs) == 0 {
		return
	}
	var mgr stats.Manager
	if x.instance != nil {
		if sm := x.instance.GetFeature(stats.ManagerType()); sm != nil {
			if m, ok := sm.(stats.Manager); ok {
				mgr = m
			}
		}
	}
	for _, uid := range userIDs {
		if mgr != nil {
			keys, ok := x.statKeyCache[uid]
			if !ok {
				email := userEmail(uid)
				keys = [2]string{
					"user>>>" + email + ">>>traffic>>>uplink",
					"user>>>" + email + ">>>traffic>>>downlink",
				}
			}
			if c := mgr.GetCounter(keys[0]); c != nil {
				c.Set(0)
			}
			if c := mgr.GetCounter(keys[1]); c != nil {
				c.Set(0)
			}
		}
		delete(x.cumTraffic, uid)
		delete(x.statKeyCache, uid)
	}
}

// aggregateStats is a fallback path that reads xray's built-in stats counters
// when LimitDispatcher is not available. Returns per-user cumulative traffic.
// Must be called with x.mu held.
func (x *Xray) aggregateStats() (map[int][2]int64, error) {
	sm := x.instance.GetFeature(stats.ManagerType())
	if sm == nil {
		return nil, nil
	}
	mgr, ok := sm.(stats.Manager)
	if !ok {
		return nil, nil
	}

	traffic := make(map[int][2]int64)
	for _, u := range x.users {
		keys := x.statKeys(u.ID)

		var dUp, dDown int64
		if c := mgr.GetCounter(keys[0]); c != nil {
			dUp = c.Set(0)
		}
		if c := mgr.GetCounter(keys[1]); c != nil {
			dDown = c.Set(0)
		}

		if dUp > 0 || dDown > 0 {
			cum := x.cumTraffic[u.ID]
			cum[0] += dUp
			cum[1] += dDown
			x.cumTraffic[u.ID] = cum
		}

		if cum := x.cumTraffic[u.ID]; cum[0] > 0 || cum[1] > 0 {
			traffic[u.ID] = cum
		}
	}
	return traffic, nil
}

// updateBandwidthLimits configures the patched xray-core bandwidth feature
// with per-user speed limits in bytes per second.
func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.mu.Lock()
	inst := x.instance
	fn := x.speedLimitFunc
	currentUsers := x.users
	x.mu.Unlock()
	if inst == nil {
		return
	}
	feat := inst.GetFeature(featurebandwidth.ManagerType())
	if feat == nil {
		return
	}
	bm, ok := feat.(featurebandwidth.Manager)
	if !ok {
		return
	}
	bm.Reset()
	if users == nil {
		users = currentUsers
	}
	for _, u := range users {
		email := userEmail(u.ID)
		if fn != nil {
			bm.SetUserLimiter(email, fn(u.UUID))
			continue
		}
		bps := int64(u.SpeedLimit) * 1_000_000 / 8
		bm.SetUserLimit(email, bps)
	}
}

// updateDispatcherLimits configures the LimitDispatcher with per-user
// device-limit admission metadata only. Speed limits are enforced by the
// patched xray-core bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}

	emailToUID := make(map[string]int, len(users)*2)
	deviceLimits := make(map[string]int)

	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
	}

	ld.UpdateLimits(emailToUID, deviceLimits, nil)
}

// xrayCreationMu serialises xrayCore.New() + globalLimitDispatcher capture
// so that concurrent Xray instances under machine mode each capture their
// own LimitDispatcher.
var xrayCreationMu sync.Mutex
