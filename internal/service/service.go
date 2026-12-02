package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/cert"
	"github.com/fearless743/fboard-node/internal/cert/dnsproviders"
	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/controlplane"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/kernel/xray"
	"github.com/fearless743/fboard-node/internal/limiter"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/monitor"
	"github.com/fearless743/fboard-node/internal/nlog"
	"github.com/fearless743/fboard-node/internal/opsutil"
	"github.com/fearless743/fboard-node/internal/tracker"
)

// finalReportTimeout bounds the best-effort final traffic report that is
// pushed while shutting down. The panel HTTP client allows up to 30s per
// request, which is far beyond the service manager's stop window (OpenRC
// gives a daemon five seconds by default), so the report is abandoned when
// it does not finish in time.
const finalReportTimeout = 1500 * time.Millisecond

type pollResult struct {
	snapshot controlplane.Snapshot
	err      error
}

// kernelControlRequest carries a remote kernel op from the orchestrator
// goroutine onto the Service.Run loop, where all mutable kernel state lives.
type kernelControlRequest struct {
	action string
	result chan error
}

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	speedTracker *limiter.SpeedTracker
	cert         *cert.Manager

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// kernelDesired is the operator-desired kernel state.
	// true (default) = keep kernel running when config+users allow it;
	// false = remote stop — ensureRunning / applyChanges must not auto-start.
	kernelDesired atomic.Bool

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel.
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
	}

	// portClaim is this service's held listen-port claim in the process-wide
	// registry (see portclaim.go). It guarantees no two nodes bind the same
	// address:port, across instances and protocols.
	portClaim *portClaim

	pushInterval int // seconds
	pullInterval int // seconds

	lastUserHash   string // hash of user list for change detection
	lastConfigHash string // hash of full config for change detection

	// pushActive prevents overlapping push goroutines.
	pushActive atomic.Bool

	// pollActive prevents overlapping REST poll goroutines.
	pollActive atomic.Bool
	pollCh     chan pollResult

	// REST reconciliation guardrails. All fields below are only touched from
	// the main Run loop (plus the poll goroutine writes pollCh), so no lock is
	// needed. They ensure a transient panel response cannot rewrite live state.
	pendingConfigHash  string
	pendingConfigCount int
	pendingRemovals    map[int]int
	pendingEmptyUsers  int
	lastMaintenance    bool
	lastWSConfigAt     atomic.Int64
	lastWSUserAt       atomic.Int64

	// pendingReportID is reused across retries so the panel can dedupe a
	// report whose response was lost (prevents double traffic accounting).
	reportMu        sync.Mutex
	pendingReportID string

	wsClient         controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents         chan controlplane.Event        // receives data events from push transport
	wsStatusCh       chan controlplane.StatusChange // receives push connectivity notifications
	wsCancel         context.CancelFunc             // cancels the WS client goroutine
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient (buildMetrics vs main loop).
	metricsMu sync.RWMutex

	// controlCh serializes remote kernel ops onto the Run loop. ControlKernel is
	// invoked from the orchestrator goroutine; touching portClaim/appliedState/
	// nodeLog there would race with the main loop. Tests that construct a Service
	// without a Run loop leave controlCh nil and execute ops inline instead.
	controlCh       chan kernelControlRequest
	controlDone     chan struct{}
	controlDoneOnce sync.Once
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.

func (s *Service) machineID() int {
	if s.cfg != nil && s.cfg.Machine != nil {
		return s.cfg.Machine.MachineID
	}
	return 0
}

// log prefers node-scoped logger, else machine-scoped, else process core.
// Ensures multi-machine instances never share remote-pull rings.
func (s *Service) log() *nlog.NodeLog {
	if s.nodeLog != nil {
		return s.nodeLog
	}
	if mid := s.machineID(); mid > 0 {
		return nlog.ForMachine(mid)
	}
	return nlog.Core()
}

func (s *Service) ensureNodeLog(protocol string, port int) *nlog.NodeLog {
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNodeOn(s.machineID(), protocol, port)
	}
	return s.nodeLog
}

// triggerServiceRestart fans the restart command out to whichever init system
// this host runs (systemd / openrc / FreeBSD rc / sysvinit / supervisor / launchd), with a
// last-resort self-respawn for hosts without any service manager (containers,
// dev shells). Mirrors the equivalent helper in internal/machine/machine.go.
//
// If the detected init system refuses the restart (e.g. systemd is installed
// but the fboard-node.service unit was never installed, or the unit name is
// wrong), we still attempt self-respawn rather than failing outright — the
// caller is expected to ack based on whether self-respawn succeeded.
func (s *Service) triggerServiceRestart(op string) error {
	svcName := opsutil.DefaultServiceName
	sys := opsutil.DetectInit(svcName)
	if sys != opsutil.InitNone {
		if err := opsutil.RestartService(sys, svcName); err == nil {
			s.log().Info(fmt.Sprintf("service restart dispatched op=%s init=%s", op, sys))
			return nil
		} else {
			s.log().Warn(fmt.Sprintf("init-based restart failed; falling back to self-respawn op=%s init=%s err=%s", op, sys, err.Error()))
		}
	} else {
		s.log().Warn(fmt.Sprintf("no service manager detected; attempting self-respawn op=%s", op))
	}

	argv0, err := os.Executable()
	if err != nil {
		return fmt.Errorf("self-respawn failed (cannot resolve argv0): %w", err)
	}
	if rerr := opsutil.SelfRespawn(argv0, os.Args); rerr != nil {
		return fmt.Errorf("self-respawn failed: %w", rerr)
	}
	s.log().Info(fmt.Sprintf("self-respawn dispatched op=%s", op))
	if op == "restart" {
		time.Sleep(1 * time.Second)
		s.kernel.Stop()
		os.Exit(0)
	}
	return nil
}

func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	// xray is the only kernel.
	k := xray.New(cfg.Kernel)

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	svc := &Service{
		cfg:             cfg,
		source:          cp,
		sink:            cp,
		kernel:          k,
		tracker:         tracker.New(),
		limiter:         l,
		speedTracker:    st,
		cert:            certMgr,
		wsEvents:        make(chan controlplane.Event, 16),
		wsStatusCh:      make(chan controlplane.StatusChange, 4),
		pollCh:          make(chan pollResult, 1),
		controlCh:       make(chan kernelControlRequest, 4),
		controlDone:     make(chan struct{}),
		pendingRemovals: make(map[int]int),
	}
	// Default: kernel should run whenever config + users allow it.
	svc.kernelDesired.Store(true)
	return svc
}

func (s *Service) Run(ctx context.Context) error {
	// 无论正常退出还是初始化失败，都唤醒正在等待回执的远程 ops，避免调用方永久阻塞。
	defer func() { s.controlDoneOnce.Do(func() { close(s.controlDone) }) }()

	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	// Handshake: get WS config + initial data in one call.
	// Transient panel failures (e.g. 429 / 5xx / network blips) must not
	// kill the node permanently: retry with backoff until the panel recovers
	// or the context is cancelled. This keeps a node that hit a rate-limit
	// (or a temporary outage) during startup from staying down until the
	// next discovery cycle.
	setupBackoff := 2 * time.Second
	for {
		if err := s.initialSetup(ctx); err != nil {
			s.log().Error("initial setup failed, retrying", "error", err, "retry_in", setupBackoff.String())
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(setupBackoff):
			}
			if setupBackoff < 30*time.Second {
				setupBackoff *= 2
				if setupBackoff > 30*time.Second {
					setupBackoff = 30 * time.Second
				}
			}
			continue
		}
		break
	}
	defer func() {
		s.kernel.Stop()
		s.releaseNodePort()
	}()

	// Set up tickers
	trackTicker := time.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pushInterval := time.Duration(math.Max(float64(s.pushInterval), 5)) * time.Second
	reportTicker := time.NewTicker(pushInterval)
	deviceReportTicker := time.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer deviceReportTicker.Stop()

	var pullTicker *time.Ticker
	var pullCh <-chan time.Time
	if s.source.SupportsPolling() {
		pullInterval := time.Duration(math.Max(float64(s.pullInterval), 5)) * time.Second
		pullTicker = time.NewTicker(pullInterval)
		pullCh = pullTicker.C
		defer pullTicker.Stop()
	}

	s.startWSClient(ctx)

	for {
		select {
		case <-ctx.Done():
			s.pushReportSync(ctx)
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsync(ctx)

		case <-pullCh:
			s.startPoll(ctx)

		case result := <-s.pollCh:
			s.applyPoll(ctx, result)

		case <-deviceReportTicker.C:
			s.reportDevices()

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.handleWSEvent(ctx, event)

		case req := <-s.controlCh:
			// 远程 ops 在此串行执行，与主循环共享的 portClaim/appliedState/nodeLog
			// 不再被并发写入。req.result 容量为 1，回执写入不会阻塞。
			req.result <- s.controlKernel(req.action)
		}
	}
}

func (s *Service) startPoll(ctx context.Context) {
	if !s.source.SupportsPolling() {
		return
	}
	// WS is the mutation path while it is healthy: the panel pushes
	// sync.config / sync.users deltas and re-pushes a full sync on every
	// (re)connect. Polling the REST baseline on top only burns CPU and JSON
	// parsing per node (proportional to the user set), so it is skipped.
	// The poll resumes automatically when WS drops — REST then becomes the
	// baseline again until the panel re-pushes a full sync.
	if s.wsConnected() {
		return
	}
	if !s.pollActive.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.pollActive.Store(false)
		pollCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		snap, err := s.source.Poll(pollCtx)
		select {
		case s.pollCh <- pollResult{snapshot: snap, err: err}:
		default:
			// Main loop is busy; drop this result and try again next tick.
		}
	}()
}

// applyPoll applies a REST snapshot through the stability guardrails:
//   - a WS event that landed after the poll started wins;
//   - while WS is connected, REST only asks the panel for a full-sync push;
//   - while WS is down, config changes need two matching polls;
//   - user removals need two confirmations; an empty list needs maintenance
//     or three confirmations.
//
// Nothing in this path may stop a healthy kernel on a single bad response.
func (s *Service) applyPoll(ctx context.Context, result pollResult) {
	if result.err != nil {
		s.log().Warn("panel poll failed; keeping current state", "error", result.err)
	}
	snap := result.snapshot
	if !snap.ConfigChanged && !snap.UsersChanged {
		return
	}

	if snap.ConfigChanged {
		s.applyRESTConfig(ctx, snap)
	}
	if snap.UsersChanged {
		s.applyRESTUsers(ctx, snap)
	}
}

func (s *Service) applyRESTConfig(ctx context.Context, snap controlplane.Snapshot) {
	if snap.Config == nil {
		return
	}
	if polledAt := snap.PolledAt.UnixNano(); polledAt > 0 && polledAt <= s.lastWSConfigAt.Load() {
		s.log().Debug("ignoring REST config older than a newer WS push")
		return
	}
	// Config carries maintenance mode. Update it even when the kernel-relevant
	// hash is unchanged, otherwise an empty user list during maintenance would
	// be treated as a suspicious transient response.
	s.lastMaintenance = snap.Maintenance
	hash := computeConfigHash(snap.Config)
	if hash == s.lastConfigHash {
		s.pendingConfigHash = ""
		s.pendingConfigCount = 0
		return
	}

	if s.wsConnected() {
		// Keep WS as the mutation path while it is healthy: ask the panel for
		// an explicit full-sync instead of applying a possibly stale snapshot.
		s.log().Info("REST config differs from current state; requesting WS full-sync")
		s.requestFullSync()
		return
	}

	if hash != s.pendingConfigHash {
		s.pendingConfigHash = hash
		s.pendingConfigCount = 1
		s.log().Info("REST config change pending confirmation", "polls", 1)
		return
	}
	s.pendingConfigCount++
	if s.pendingConfigCount < 2 {
		s.log().Info("REST config change pending confirmation", "polls", s.pendingConfigCount)
		return
	}

	s.pendingConfigHash = ""
	s.pendingConfigCount = 0
	s.log().Info("applying REST config after confirmation")
	s.handleWSEvent(ctx, controlplane.Event{
		Type:        controlplane.EventSyncConfig,
		Source:      "rest",
		Config:      snap.Config,
		Maintenance: snap.Maintenance,
	})
}

func (s *Service) applyRESTUsers(ctx context.Context, snap controlplane.Snapshot) {
	if snap.Users == nil {
		return
	}
	if polledAt := snap.PolledAt.UnixNano(); polledAt > 0 && polledAt <= s.lastWSUserAt.Load() {
		s.log().Debug("ignoring REST users older than a newer WS push")
		return
	}
	if computeUserHash(snap.Users) == s.lastUserHash {
		s.pendingEmptyUsers = 0
		return
	}
	if len(snap.Users) > 0 {
		s.pendingEmptyUsers = 0
	}

	if s.wsConnected() {
		s.log().Info("REST users differ from current state; requesting WS full-sync")
		s.requestFullSync()
		return
	}

	if len(snap.Users) == 0 {
		if len(s.lastUsers) == 0 {
			s.pendingEmptyUsers = 0
			return
		}
		if s.lastMaintenance || snap.Maintenance {
			s.pendingEmptyUsers = 0
			s.stopKernelForNoUsers(ctx, "maintenance mode")
			return
		}
		s.pendingEmptyUsers++
		if s.pendingEmptyUsers < 3 {
			s.log().Warn("REST returned an empty user list; keeping current users",
				"polls", s.pendingEmptyUsers, "maintenance", snap.Maintenance)
			return
		}
		s.pendingEmptyUsers = 0
		s.stopKernelForNoUsers(ctx, "empty user list confirmed by 3 REST polls")
		return
	}
	s.pendingEmptyUsers = 0

	effective := s.applyPendingRemovals(snap.Users)
	hash := computeUserHash(effective)
	if hash == s.lastUserHash {
		return
	}
	if hk, ok := s.kernel.(interface{ SupportsHitlessUsers() bool }); ok && !hk.SupportsHitlessUsers() {
		s.log().Warn("applying REST user changes on a protocol without hitless user updates; kernel may restart once")
	}
	s.log().Info("applying REST users after confirmation",
		"effective", len(effective), "snapshot", len(snap.Users))
	s.applyUserUpdate(ctx, effective, hash)
}

// applyPendingRemovals keeps users that disappeared from a single REST
// snapshot until the removal is confirmed by a second consecutive poll.
func (s *Service) applyPendingRemovals(snapshotUsers []model.UserSpec) []model.UserSpec {
	if s.pendingRemovals == nil {
		s.pendingRemovals = make(map[int]int)
	}
	present := make(map[int]struct{}, len(snapshotUsers))
	for _, u := range snapshotUsers {
		present[u.ID] = struct{}{}
	}

	effective := append([]model.UserSpec(nil), snapshotUsers...)
	for _, old := range s.lastUsers {
		if _, ok := present[old.ID]; ok {
			delete(s.pendingRemovals, old.ID)
			continue
		}
		s.pendingRemovals[old.ID]++
		if s.pendingRemovals[old.ID] < 2 {
			effective = append(effective, old)
			s.log().Warn("REST user missing; deferring removal until confirmed",
				"user_id", old.ID, "polls", s.pendingRemovals[old.ID])
			continue
		}
		delete(s.pendingRemovals, old.ID)
		s.log().Info("REST user removal confirmed", "user_id", old.ID)
	}
	return effective
}

// stopKernelForNoUsers is the only path that stops a healthy kernel because
// the panel has no users for this node. It is deliberately explicit and
// logged; a transient empty response is filtered out before this point.
func (s *Service) stopKernelForNoUsers(ctx context.Context, reason string) {
	_ = ctx
	if !s.kernel.IsRunning() {
		s.prepareUserState(nil)
		return
	}
	s.log().Warn("no users available; stopping kernel", "reason", reason)
	s.kernel.Stop()
	s.releaseNodePort()
	s.appliedState.Config = nil
	s.appliedState.Users = nil
	s.prepareUserState(nil)
}

func (s *Service) wsConnected() bool {
	return s.wsClient != nil && s.wsClient.IsConnected()
}

func (s *Service) requestFullSync() {
	if s.wsClient != nil {
		s.wsClient.RequestFullSync()
	}
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}
	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}
	s.lastMaintenance = bootstrap.Maintenance

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	if err := validateNodeRuntime(s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert()); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.lastConfigHash = computeConfigHash(bootstrap.Config)
	s.log().Debug("initial config hash", "hash", shortHash(s.lastConfigHash))
	s.updateUserState(bootstrap.Users)

	s.log().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if len(bootstrap.Users) == 0 {
		s.log().Warn("no users, kernel will not start until users are available")
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	s.applyRemoteOverrides(ctx, bootstrap.Config)
	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil {
		return false
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" && nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		s.log().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		s.log().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false
}

// validatePanelCertPaths whitelists panel-supplied cert_file/key_file before
// they are ever opened. File mode is only reachable with an explicit
// cert_mode=file or auto-detected file paths; in both cases both paths must
// pass config.ValidateCertFilePath. Anything else is rejected and file mode
// is never used for this update.
func validatePanelCertPaths(newCfg *config.CertConfig, configDir string) error {
	mode := strings.ToLower(strings.TrimSpace(newCfg.CertMode))
	usesFile := mode == "file" ||
		(mode == "" && !newCfg.AutoTLS &&
			strings.TrimSpace(newCfg.CertFile) != "" && strings.TrimSpace(newCfg.KeyFile) != "")
	if !usesFile {
		return nil
	}
	if err := config.ValidateCertFilePath(newCfg.CertFile, configDir); err != nil {
		return fmt.Errorf("cert_file: %w", err)
	}
	if err := config.ValidateCertFilePath(newCfg.KeyFile, configDir); err != nil {
		return fmt.Errorf("key_file: %w", err)
	}
	return nil
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) bool {
	if newCfg == nil {
		return false
	}
	if err := validatePanelCertPaths(newCfg, s.cfg.Kernel.ConfigDir); err != nil {
		s.log().Error("refusing panel cert config: illegal file path", "error", err)
		return false
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		s.log().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			s.log().Info(msg)
		}
	}
	return changed
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed mailbox with bootstrap state so delta events can be applied
	// incrementally instead of always triggering REST reconciliation.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: state.Config})
	}
	if state.HasUsers {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: state.Users})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		// WS-only: a delta arrived before the full baseline. The panel
		// re-pushes full sync on every (re)connect, so just wait for it.
		s.log().Warn("ws state may be stale, waiting for full sync")
	}
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Cached()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.
//
// WS-only: the panel pushes a full sync (sync.config + sync.users) on every
// (re)connect, so there is nothing to poll — just track liveness.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.Connected {
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			s.log().Info("ws connected")
		}
		// Full sync arrives automatically from the panel on (re)connect.
	} else {
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			s.log().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	source := event.Source
	if source == "" {
		source = "ws"
	}
	switch event.Type {
	case controlplane.EventSyncConfig:
		if event.Config == nil {
			return
		}
		if source == "ws" {
			s.lastWSConfigAt.Store(time.Now().UnixNano())
		}
		// Maintenance is intentionally not part of NodeSpec/hash; still keep
		// the flag current even when the kernel config itself is unchanged.
		s.lastMaintenance = event.Maintenance
		newConfigHash := computeConfigHash(event.Config)
		s.log().Debug("config event hash", "source", source,
			"hash", shortHash(newConfigHash), "current", shortHash(s.lastConfigHash))
		if newConfigHash == s.lastConfigHash {
			return
		}
		if err := validateNodeRuntime(s.kernel.Protocols(), event.Config, s.cert.TLSCert()); err != nil {
			s.log().Warn("config validation failed, ignoring update", "source", source, "error", err)
			return
		}
		// Initialize nodeLog on first config
		if s.nodeLog == nil {
			s.nodeLog = nlog.ForNodeOn(s.machineID(), event.Config.Protocol, event.Config.ServerPort)
		}
		s.nodeLog.Info(fmt.Sprintf("config updated via %s", source))
		s.metricsMu.Lock()
		s.lastConfig = event.Config
		s.metricsMu.Unlock()
		s.lastConfigHash = newConfigHash
		s.applyRemoteOverrides(ctx, event.Config)
		s.applyChanges(ctx, true, false)

	case controlplane.EventSyncUsers:
		if source == "ws" {
			s.lastWSUserAt.Store(time.Now().UnixNano())
		}
		if event.Users == nil {
			return
		}
		if len(event.Users) == 0 {
			// Explicit empty full-sync: maintenance mode or an empty group.
			// Stop through one logged path instead of UpdateUsers([]), which
			// would implicitly stop the kernel inside the xray adapter.
			s.stopKernelForNoUsers(ctx, "empty user list from "+source+" full-sync")
			return
		}
		newHash := computeUserHash(event.Users)
		if newHash == s.lastUserHash {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users updated via %s, %d users", source, len(event.Users)))
		}
		s.applyUserUpdate(ctx, event.Users, newHash)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users delta: %s, %d users", event.DeltaAction, len(event.DeltaUsers)))
		}
		s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers)

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	case controlplane.EventSyncUpgrade:
		// Remote upgrade: run fbctl upgrade in background. fbctl binary is
		// resolved via opsutil (PATH + install paths); outcome is reported to
		// the panel via WS op.ack.
		version := event.DeltaAction
		if version == "" {
			version = "latest"
		}
		if err := opsutil.ValidateUpgradeVersion(version); err != nil {
			s.log().Warn("remote upgrade rejected: invalid version", "error", err)
			if s.wsClient != nil {
				s.wsClient.SendOpAck("upgrade", "failed", err.Error())
			}
			return
		}
		checksum, err := opsutil.NormalizeChecksum(event.UpgradeChecksum)
		if err != nil {
			s.log().Warn("remote upgrade rejected: invalid checksum", "error", err)
			if s.wsClient != nil {
				s.wsClient.SendOpAck("upgrade", "failed", err.Error())
			}
			return
		}
		if checksum == "" {
			s.log().Warn("remote upgrade without checksum: archive will not be verified")
		}
		s.log().Info(fmt.Sprintf("remote upgrade requested, version: %s", version))

		ack := func(status, detail string) {
			if s.wsClient != nil {
				s.wsClient.SendOpAck("upgrade", status, detail)
			}
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					s.log().Error("remote upgrade panicked",
						"panic", fmt.Sprint(r),
						"stack", string(debug.Stack()),
					)
					ack("failed", fmt.Sprintf("upgrade panicked: %v", r))
				}
			}()
			fbctl := opsutil.ResolveFbctl()
			if fbctl == "" {
				s.log().Error("remote upgrade failed: fbctl not found in PATH or /usr/{local/,}{bin,sbin}/fbctl")
				ack("failed", "fbctl binary not found on host; install via install.sh or `make install`")
				return
			}
			args := []string{"upgrade", "--version", version}
			if checksum != "" {
				args = append(args, "--checksum", checksum)
			}
			out, err := exec.Command(fbctl, args...).CombinedOutput()
			if err != nil {
				detail := string(out)
				if detail == "" {
					detail = err.Error()
				}
				s.log().Error(fmt.Sprintf("remote upgrade failed: %v, output: %s", err, string(out)))
				ack("failed", detail)
				return
			}
			s.log().Info(fmt.Sprintf("remote upgrade completed: %s", string(out)))
			ack("ok", "")

			if rerr := s.triggerServiceRestart("upgrade"); rerr != nil {
				s.log().Warn(fmt.Sprintf("remote upgrade: service restart not dispatched, error: %v", rerr))
			}
		}()

	case controlplane.EventSyncRestart:
		// Legacy event: map to kernel restart (process restart is reserved for upgrade).
		s.log().Info("remote kernel restart requested (legacy sync.restart)")
		if err := s.controlKernel("restart"); err != nil {
			s.log().Error("remote kernel restart failed", "error", err)
			if s.wsClient != nil {
				s.wsClient.SendOpAck("kernel.restart", "failed", err.Error())
			}
		} else if s.wsClient != nil {
			s.wsClient.SendOpAck("kernel.restart", "ok", "")
		}
	default:
		s.log().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}

	s.metricsMu.RLock()
	prevUsers = append([]model.UserSpec(nil), s.lastUsers...)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	// Refuse to bind an address already claimed by another node (any instance,
	// any protocol) instead of sharing the socket or failing obscurely.
	cl, err := claimPort(nc.ListenIP, nc.ServerPort, s.claimOwner(nc), s.portClaim)
	if err != nil {
		s.log().Error("refusing to start kernel: listen port conflict", "error", err)
		return false
	}
	s.portClaim = cl
	if err := s.kernel.Start(nc, users, s.cert.TLSCert()); err != nil {
		// Kernel not running: hold no claim so a later retry re-evaluates.
		s.releaseNodePort()
		s.log().Error("failed to start kernel", "error", err)
		return false
	}

	s.appliedState.Config = nc
	s.appliedState.Users = users

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNodeOn(s.machineID(), nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		// 动态取当前 logger：配置更新会重建 s.nodeLog，回调不能捕获首次启动时的旧实例。
		s.log().Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// claimOwner identifies this node service in port-conflict errors.
func (s *Service) claimOwner(nc *model.NodeSpec) portOwner {
	inst := ""
	node := 0
	if s.cfg != nil {
		inst = s.cfg.InstanceID
		node = s.cfg.Panel.NodeID
	}
	if inst == "" {
		inst = fmt.Sprintf("machine-%d", s.machineID())
	}
	return portOwner{
		instance: fmt.Sprintf("%s/node-%d", inst, node),
		proto:    nc.Protocol,
	}
}

// releaseNodePort drops this service's held listen-port claim, if any.
func (s *Service) releaseNodePort() {
	releasePort(s.portClaim)
	s.portClaim = nil
}

// claimNodePortForReload validates the pending config against the port
// registry before a kernel Reload. On conflict the reload is refused and the
// currently running kernel is left untouched.
func (s *Service) claimNodePortForReload(nc *model.NodeSpec) error {
	cl, err := claimPort(nc.ListenIP, nc.ServerPort, s.claimOwner(nc), s.portClaim)
	if err != nil {
		return err
	}
	s.portClaim = cl
	return nil
}

// ensureRunning starts the kernel if it is not running and there are users +
// config available. Returns true if the kernel is running afterwards.
// Honors kernelDesired: when false (remote stop), never auto-start.
func (s *Service) ensureRunning() bool {
	if s.kernel.IsRunning() {
		return true
	}
	if !s.kernelDesired.Load() {
		return false
	}
	if len(s.lastUsers) > 0 && s.lastConfig != nil {
		return s.startKernel(s.lastConfig, s.lastUsers)
	}
	return false
}

// ControlKernel submits a remote kernel op to the Run loop and waits for the result.
func (s *Service) ControlKernel(action string) error {
	if s.controlCh == nil {
		// 无 Run 循环（单测/未启动实例）：直接执行，保持旧行为。
		return s.controlKernel(action)
	}
	req := kernelControlRequest{action: action, result: make(chan error, 1)}
	select {
	case s.controlCh <- req:
	case <-s.controlDone:
		return fmt.Errorf("service is stopped")
	}
	select {
	case err := <-req.result:
		return err
	case <-s.controlDone:
		return fmt.Errorf("service stopped while handling control request")
	}
}

// controlKernel performs remote kernel lifecycle ops for this node service.
// 必须在 Run 循环内执行（单测无循环时直接调用），避免与主循环并发写共享状态。
//
//	stop:    mark undesired + Stop kernel (survives user/config sync)
//	start:   mark desired + Start with lastConfig/lastUsers
//	reload:  Reload (requires desired + known config/users); fails if stopped by ops
//	restart: mark desired + force Start (rebuild even if hash unchanged)
func (s *Service) controlKernel(action string) error {
	action = strings.ToLower(strings.TrimSpace(action))
	switch action {
	case "stop":
		s.log().Info("remote kernel stop requested")
		s.kernelDesired.Store(false)
		s.kernel.Stop()
		s.releaseNodePort()
		s.appliedState.Config = nil
		s.appliedState.Users = nil
		s.log().Info("kernel stopped by remote ops")
		return nil

	case "start":
		s.log().Info("remote kernel start requested")
		s.kernelDesired.Store(true)
		s.metricsMu.RLock()
		cfg := s.lastConfig
		users := s.lastUsers
		s.metricsMu.RUnlock()
		if cfg == nil {
			return fmt.Errorf("no config available to start kernel")
		}
		if len(users) == 0 {
			return fmt.Errorf("no users available to start kernel")
		}
		if s.kernel.IsRunning() {
			s.log().Info("kernel already running")
			return nil
		}
		if !s.startKernel(cfg, users) {
			return fmt.Errorf("start kernel failed")
		}
		s.log().Info("kernel started by remote ops")
		return nil

	case "reload":
		s.log().Info("remote kernel reload requested")
		if !s.kernelDesired.Load() {
			return fmt.Errorf("kernel is stopped by remote ops; start first")
		}
		s.metricsMu.RLock()
		cfg := s.lastConfig
		users := s.lastUsers
		s.metricsMu.RUnlock()
		if cfg == nil || len(users) == 0 {
			return fmt.Errorf("no config/users available to reload kernel")
		}
		if !s.kernel.IsRunning() {
			if !s.startKernel(cfg, users) {
				return fmt.Errorf("start kernel failed during reload")
			}
			s.log().Info("kernel started by remote ops (reload while stopped)")
			return nil
		}
		if err := s.claimNodePortForReload(cfg); err != nil {
			return fmt.Errorf("refusing kernel reload: %w", err)
		}
		if err := s.kernel.Reload(cfg, users, s.cert.TLSCert()); err != nil {
			s.log().Warn("reload failed, forcing start", "error", err)
			if !s.startKernel(cfg, users) {
				return fmt.Errorf("reload failed and start fallback failed: %w", err)
			}
		} else {
			s.appliedState.Config = cfg
			s.appliedState.Users = users
		}
		s.log().Info("kernel reloaded by remote ops")
		return nil

	case "restart":
		s.log().Info("remote kernel restart requested")
		s.kernelDesired.Store(true)
		s.metricsMu.RLock()
		cfg := s.lastConfig
		users := s.lastUsers
		s.metricsMu.RUnlock()
		if cfg == nil {
			return fmt.Errorf("no config available to restart kernel")
		}
		if len(users) == 0 {
			return fmt.Errorf("no users available to restart kernel")
		}
		// Force Start so hash-equal Reload no-op cannot skip the rebuild.
		if !s.startKernel(cfg, users) {
			return fmt.Errorf("restart kernel failed")
		}
		s.log().Info("kernel restarted by remote ops")
		return nil

	default:
		return fmt.Errorf("unknown kernel action %q", action)
	}
}

// KernelState returns whether the embedded kernel is currently running and
// whether the operator currently desires it to run (false after remote stop).
func (s *Service) KernelState() (running, desired bool) {
	return s.kernel.IsRunning(), s.kernelDesired.Load()
}

// ─── User update entry points ───────────────────────────────────────────────

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
// When kernelDesired is false, only user state is updated (kernel stays stopped).
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	if len(users) == 0 {
		s.stopKernelForNoUsers(ctx, "applyUserUpdate empty user list")
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return
	}
	if !s.kernelDesired.Load() {
		s.prepareUserState(users)
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return
	}
	if !s.kernel.IsRunning() {
		// The kernel may have been stopped because the previous user set was
		// empty. Record the new users and (re)start with the last config.
		prevUsers, prevHash := s.prepareUserState(users)
		if s.lastConfig != nil {
			if !s.startKernel(s.lastConfig, users) {
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return
	}

	prevUsers, prevHash := s.prepareUserState(users)
	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		s.log().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta applies an incremental user change (add or remove) directly
// via the kernel's atomic user API. Kernel updates run before updateUserState.
// When kernelDesired is false, only local user state is updated.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) {
	switch action {
	case "add":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		merged := mergeUsers(s.lastUsers, deltaUsers)

		if !s.kernelDesired.Load() {
			s.prepareUserState(merged)
			return
		}
		if !s.kernel.IsRunning() {
			prevUsers, prevHash := s.prepareUserState(merged)
			if s.lastConfig != nil {
				if !s.startKernel(s.lastConfig, merged) {
					s.restoreUserState(prevUsers, prevHash)
				}
			}
			return
		}

		// O(n+m) lookup: build index from lastUsers, then scan deltas.
		oldByID := make(map[int]model.UserSpec, len(s.lastUsers))
		for _, old := range s.lastUsers {
			oldByID[old.ID] = old
		}
		for _, delta := range deltaUsers {
			if old, ok := oldByID[delta.ID]; ok && old.UUID != delta.UUID {
				// UUID 变更时旧凭证若未移除会继续可用，失败必须可见以便重试/告警。
				if _, err := s.kernel.RemoveUsers([]model.UserSpec{old}); err != nil {
					s.log().Warn(fmt.Sprintf("RemoveUsers for UUID change failed: %v", err))
				}
			}
		}

		prevUsers, prevHash := s.prepareUserState(merged)
		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			s.log().Warn(fmt.Sprintf("AddUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				s.log().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)
		if len(filtered) == 0 {
			// Last user removed: use the explicit stop path instead of
			// RemoveUsers, which would stop the kernel as a side effect.
			s.stopKernelForNoUsers(ctx, "last user removed by ws delta")
			return
		}

		if !s.kernelDesired.Load() || !s.kernel.IsRunning() {
			s.prepareUserState(filtered)
			return
		}

		prevUsers, prevHash := s.prepareUserState(filtered)
		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			s.log().Warn(fmt.Sprintf("RemoveUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				s.log().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && removed > 0 {
			s.nodeLog.Info(fmt.Sprintf("users removed: -%d", removed))
		}

	default:
		s.log().Warn(fmt.Sprintf("unknown user delta action: %s", action))
	}
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// applyChanges applies config changes to the kernel. User-only changes are
// handled by applyUserUpdate/applyUserDelta directly via the atomic user API.
// When kernelDesired is false, config is kept in memory but kernel is not started.
func (s *Service) applyChanges(ctx context.Context, configChanged, usersChanged bool) {
	if !configChanged {
		return
	}

	if s.lastConfig == nil || len(s.lastUsers) == 0 {
		if len(s.lastUsers) == 0 {
			s.kernel.Stop()
			s.releaseNodePort()
			s.appliedState.Users = nil
		}
		return
	}

	// Remote stop: do not auto-start / reload until operator starts again.
	if !s.kernelDesired.Load() {
		return
	}

	// If config changed, delegate to kernel.Reload. The kernel implementation
	// decides whether to hot-swap users, reconstruct inbounds, or restart itself.
	if configChanged && s.kernel.IsRunning() {
		if err := s.claimNodePortForReload(s.lastConfig); err != nil {
			s.log().Error("refusing kernel reload: listen port conflict, keeping previous config", "error", err)
			return
		}
		if err := s.kernel.Reload(s.lastConfig, s.lastUsers, s.cert.TLSCert()); err != nil {
			s.log().Warn(fmt.Sprintf("reload failed, restarting: %v", err))
			s.startKernel(s.lastConfig, s.lastUsers)
		} else {
			s.appliedState.Config = s.lastConfig
			s.appliedState.Users = s.lastUsers
			if s.nodeLog != nil {
				s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			}
		}
	} else if !s.kernel.IsRunning() {
		s.startKernel(s.lastConfig, s.lastUsers)
	}
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() {
		return
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		s.log().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Release pooled resources back to the kernel (if supported).
	if r, ok := s.kernel.(kernel.TrafficDataReleaser); ok {
		r.ReleaseTrafficData(traffic, aliveIPs)
	}

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// pushReportAsync sends the report via WS node.status. Only one push runs at a time.
// WS sends are non-blocking (buffered channel); on disconnect the flushed
// tracker data is restored for the next tick.
func (s *Service) pushReportAsync(ctx context.Context) {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		s.log().Debug("push already in progress, skipping")
		return
	}

	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	reportID := s.currentReportID()

	go func() {
		defer s.pushActive.Store(false)
		defer func() {
			if r := recover(); r != nil {
				s.log().Error("report push panicked",
					"panic", fmt.Sprint(r),
					"stack", string(debug.Stack()),
				)
			}
		}()
		// Metrics collection (gopsutil, stats snapshots) runs off the service
		// loop so a slow /proc or disk cannot delay config/user sync events.
		status := monitor.Cached()
		metrics := s.buildMetrics(status)
		metrics["kernel_status"] = s.kernel.IsRunning()
		reportCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := s.sink.Report(reportCtx, controlplane.ReportPayload{ReportID: reportID, Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
			s.log().Debug("report failed; will retry with the same report id", "error", err)
			if len(traffic) > 0 {
				s.tracker.RestoreTraffic(traffic)
			}
			if len(aliveIPs) > 0 {
				s.tracker.RestoreAliveIPs(aliveIPs)
			}
			return
		}
		s.finishReportID(reportID)
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// pushReportSync is used only during shutdown to ensure final data is sent.
//
// The report is best-effort over WS (non-blocking channel send) and is
// abandoned when it does not finish in time so shutdown stays within the
// service manager's stop window.
func (s *Service) pushReportSync(ctx context.Context) {
	if !s.sink.SupportsReporting() {
		return
	}
	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()

	reportID := s.currentReportID()
	// 调用方处于 ctx.Done() 分支，ctx 已取消；若直接派生，最终报告必然立即失败。
	// WithoutCancel 保留 ctx 上的值但不继承取消信号，让关机前最后一次上报有机会完成。
	syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalReportTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log().Error("final report panicked",
					"panic", fmt.Sprint(r),
					"stack", string(debug.Stack()),
				)
				done <- fmt.Errorf("final report panicked: %v", r)
			}
		}()
		status := monitor.Cached()
		metrics := s.buildMetrics(status)
		metrics["kernel_status"] = s.kernel.IsRunning()
		done <- s.sink.Report(syncCtx, controlplane.ReportPayload{ReportID: reportID, Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics})
	}()

	select {
	case err := <-done:
		if err != nil {
			s.log().Warn("failed to push final report", "error", err)
		} else {
			s.finishReportID(reportID)
		}
	case <-time.After(finalReportTimeout):
		s.log().Warn("final report timed out, continuing shutdown", "timeout", finalReportTimeout)
	}
}

// currentReportID returns the idempotency key for the next report. It is only
// replaced after a report is acknowledged, so retries reuse the same ID.
func (s *Service) currentReportID() string {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	if s.pendingReportID == "" {
		s.pendingReportID = newReportID()
	}
	return s.pendingReportID
}

func (s *Service) finishReportID(id string) {
	s.reportMu.Lock()
	if s.pendingReportID == id {
		s.pendingReportID = ""
	}
	s.reportMu.Unlock()
}

func newReportID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = 0
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":    s.speedTracker.HasLimits(),
		"limited_users": s.speedTracker.LimitedUserCount(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(model.CanonicalizeForHash(cfg))
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := users
	// Fast path: check if already sorted by ID to avoid copy+sort.
	if !sort.SliceIsSorted(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID }) {
		sorted = make([]model.UserSpec, len(users))
		copy(sorted, users)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	}

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch() {
	if s.wsClient == nil || !s.wsClient.IsConnected() {
		return
	}

	devices := s.tracker.FlushAliveIPs()
	// FlushAliveIPs returns nil if no changes since last flush
	if devices == nil {
		s.log().Debug("device snapshot unchanged, skipping")
		return
	}
	s.sink.ReportDevices(s.wsClient, devices)
	s.log().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports device snapshot to panel.
func (s *Service) reportDevices() {
	s.sendDeviceBatch()
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported", spec.Protocol)
	}
	if err := validateTLSRequirements(spec, tls); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert) error {
	needsCert := false
	switch spec.Protocol {
	case "hysteria", "hysteria2", "tuic", "anytls", "trusttunnel":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			needsCert = true
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
