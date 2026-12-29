package tunnel

import (
	"encoding/binary"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/ipv4"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
)

type packetBatchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

const (
	fecHeaderLen          = 6 // kcp-go FEC header: seqid(4B) + type(2B); followed by 2B payload len
	fecTypeData           = 0x00f1
	fecTypeParity         = 0x00f2
	fecTypeTailParity     = 0x00f4 // shortened-RS tail-closing parity packet (never pruned)
	fecTypeHARQParity     = 0x00f5 // Type-II RS-HARQ repair parity packet (never pruned)
	fecTypeHARQTailParity = 0x00f6 // Type-II RS-HARQ tail repair parity packet (never pruned)
	fecTypeBypass         = 0x03f1 // explicit 0% FEC bypass data packet (dynamic-FEC peers)
	kcpCmdPush            = 81
	kcpCmdAck             = 82
	kcpCmdWask            = 83
	kcpCmdWins            = 84
	kcpMinHeader          = 24
	ackBypassMaxSz        = 160

	overloadFloorMbps    = 4.0
	startupInitMbps      = 16.0
	wireOverheadIPv4     = 84 // Eth(14)+IPv4(20)+TCP(20)+TLS(13)+AEAD(16) ≈ 83B
	wireOverheadIPv6     = 104
	defaultAutoInitMbps  = 250.0
	defaultAutoMaxMbps   = 1000.0
	hardAutoCapMbps      = 2500.0
	dynamicMaxFECPct     = 60               // max FEC% when dynamic multi-tier FEC (20/8, 20/12) is negotiated
	extMaxFECPct         = 95               // max FEC% when extended K=40 tiers (40/10..40/38) are negotiated
	defaultFECDownWarmup = 10 * time.Second // hold full configured FEC for 10s of clean flow before scaling down
	defaultFECDownStep   = 2 * time.Second  // -1% FEC every 2s after warm-up (30%->20% at 30s, 30%->0% at 70s)
	defaultFECIdleReset  = 12 * time.Second // restore full configured FEC after >=12s without continuous flow

	bbrStartup uint8 = 1
	bbrDrain   uint8 = 2
	bbrProbeBW uint8 = 3

	probeCruise uint8 = 0
	probeDown   uint8 = 1
	probeUp     uint8 = 2

	sessCapDynamic uint8 = 1 << 0
	sessCapExt     uint8 = 1 << 1
	sessCapTail    uint8 = 1 << 2
)

type BrutalStats struct {
	TargetMbps          float64
	EffectiveTargetMbps float64
	WireMbps            float64
	LossRatio           float64
	PacedPackets        uint64
	BypassedACKs        uint64
	PrunedFECPackets    uint64
	ActiveFECPct        int
	ActiveParityShards  int
}

// peerSession tracks strictly per-KCP-session sequence state (maxSN, rxUNA for InFlight,
// and pre-FEC RX PUSH gap tracking for physical wire loss estimation).
type peerSession struct {
	snMu           sync.Mutex
	hasMaxSN       bool
	maxSN          uint32
	txMaxSN        atomic.Uint32
	rxUNA          atomic.Uint32
	hasRxUNA       atomic.Bool
	rxSNMu         sync.Mutex
	rxHasMaxSN     bool
	rxMaxSN        uint32
	rxMaxSNTimeNs  int64
	rxSeenMask     uint64
	rxPendingExp   uint64
	rxPendingMiss  uint64
	rxPendingReord uint64
	rxTotalFlushed uint64
	lastActiveNs   atomic.Int64
	host           *hostPacer
}

// hostPacer aggregates Brutal pacing, loss estimation, overload self-protection,
// and negotiated bandwidth ceiling per remote IP across all parallel/striped KCP
// sessions sharing the same physical path.
type hostPacer struct {
	mu                      sync.Mutex
	hostKey                 string
	ceilingTargetBps        float64 // configured or negotiated min(server, client) ceiling
	effectiveTargetBps      float64 // overload-guarded / auto-tuned active goodput target
	probeMaxBps             float64 // upper ceiling for auto_tune upward probing
	explicitMax             bool    // true when max_bandwidth_mbps was explicitly configured/negotiated
	knownWireCapBps         float64 // learned port/path wire ceiling to avoid FEC-restore policer collisions
	tokens                  float64
	lastRefill              time.Time
	winNew                  uint64
	winRetrans              uint64
	winStart                time.Time
	winStartFECPct          int
	winAckedSegs            atomic.Uint64
	lossEWMA                float64
	deliveryEWMA            float64
	overloadStreak          int
	recoverStreak           int
	activeFECPct            atomic.Int32 // adaptive FEC overhead percentage (0..maxFECPctForHost, e.g. 0..30 legacy, 0..60 dynamic, 0..95 ext)
	dynamicFEC              atomic.Bool  // true once peer negotiated capDynamicFEC (unlocks 20/8 & 20/12 tiers)
	extFEC                  atomic.Bool  // true once peer negotiated capExtFEC (unlocks K=40 tiers 4..7)
	tailFEC                 atomic.Bool  // true once peer negotiated capTailFEC (unlocks 2ms tail-closing RS parity)
	fecColdFastConverge     bool         // true on cold start without memory: faster clean scale-down after 3s
	fecPinPct               int          // >=0 freezes autonomous FEC changes at this test pin (guarded by mu)
	fecUpStreak             int
	fecExtUpStreak          int
	fecExtDownStreak        int
	fecDownSince            time.Time
	fecWarmupDone           bool
	cleanBulkStreak         int
	fecFloorPct             int
	fecFloorUntil           time.Time
	fecProbeActive          bool      // verifying whether a recent FEC scale-up actually reduced loss / lifted delivery
	fecProbePrevPct         int       // FEC% immediately before the scale-up being verified
	fecProbeBaseDeliv       float64   // pre-escalation ACKed delivery rate (bytes/s)
	fecProbeBaseWire        float64   // pre-escalation paced wire rate (bytes/s)
	fecProbeBaseLoss        float64   // pre-escalation loss ratio
	fecProbeAt              time.Time // timestamp when the FEC probe began
	fecProbeWindows         int       // post-settle bulk windows observed for this probe
	fecProbeBadWindows      int       // consecutive post-settle bulk windows confirming policer stall/drop
	fecPolicerCapPct        int       // temporary FEC% ceiling after a policer-rollback
	fecPolicerCapUntil      time.Time // expiry of fecPolicerCapPct & policerCapActive
	policerCapActive        bool      // true while enforcing knownWireCapBps after a cold-start policer rollback
	lastFlowAt              time.Time
	lastFlowNs              atomic.Int64
	rxFECData               atomic.Uint64
	rxFECParity             atomic.Uint64
	rxLastFECData           atomic.Uint64
	rxLastFECParity         atomic.Uint64
	rxObservedFECPct        atomic.Int32 // observed remote->local FEC% (-1 when not enough samples)
	minSRTTMs               int32
	lastSRTTMs              int32
	lastRTTVarMs            int32
	minSRTTAt               time.Time
	maxDeliveredBps         float64
	prevSafeTargetBps       float64
	cruiseUntil             time.Time
	fecHoldUntil            time.Time
	lastCleanLossAt         time.Time
	probingUp               bool
	hasCleanBaseline        bool
	plateauStreak           int
	kneeStreak              int
	cleanLossStreak         int
	appliedWnd              int
	appliedRcvWnd           int
	ackDupCount             atomic.Int32
	appliedInterval         int
	intBootstrapped         bool
	lowTxStreak             int
	appliedACKNoDelay       bool
	lowACKStreak            int
	lastTxBps               float64
	lastTxAt                time.Time
	lastRxBps               float64
	lastRxAt                time.Time
	lastProbeAt             time.Time
	lastLoggedTargetMbps    float64
	wireBps                 float64
	kcpBucket               *ratelimit.Bucket
	kcpBucketBps            float64
	sessions                map[*kcp.UDPSession]struct{}
	sessTelemetry           map[*kcp.UDPSession]kcp.SessionTelemetry
	sessCaps                map[*kcp.UDPSession]uint8
	srttSeeded              atomic.Bool
	retransEWMA             float64
	winWireBytes            uint64
	congested               bool
	rttBloatStreak          int
	rttCleanStreak          int
	srttElevatedSince       time.Time
	srttElevatedMinMs       int32
	backoffUntil            time.Time
	backoffSRTTMs           int32
	peakDelivWireBps        float64
	peakDelivAt             time.Time
	prevNetSRTTMs           int32
	drainStartAt            time.Time
	drainUntil              time.Time
	drainGain               float64
	capConfirmCount         int
	prevProbeDelivBps       float64
	rxLossInitExp           atomic.Uint64
	rxLossInitMiss          atomic.Uint64
	rxLossInitReord         atomic.Uint64
	rxLossInitLastPub       atomic.Uint64
	rxLossWinExpect         atomic.Uint64
	rxLossWinMissing        atomic.Uint64
	rxLossWinReordered      atomic.Uint64
	rxLossWinStartNs        atomic.Int64
	rxRawLossEWMA           float64
	rxLossHasSample         atomic.Bool
	rxLossTracker           lossTracker
	fate                    phaseFate
	randomLossEst           float64
	randomLossProven        bool
	peerRawLoss             float64
	peerRawLossValid        bool
	peerRawExp              uint32
	peerRawLost             uint32
	peerRawLastAt           time.Time
	peerSteadyLoss          float64
	peerSteadyHasSample     bool
	peerSteadyExp           uint32
	peerSteadyLost          uint32
	peerSteadyInit          bool
	peerWinExp              uint32
	peerWinLost             uint32
	peerWinInit             bool
	lastOOBSentNs           atomic.Int64
	lastOOBReportedPermille atomic.Int32
	bbrStarted              bool
	bbrState                uint8
	startupCapBps           float64
	startupBestDeliv        float64
	startupFullRounds       int
	startupOverrunRounds    int
	probeSubState           uint8
	probeGain               float64
	probeStartAt            time.Time
	probeUpDelivSum         float64
	probeUpDelivCnt         int
	probeCruiseDelivEWMA    float64
	probeAcceptStreak       int
	nextDownCheckAt         time.Time
	resumeWireBps           float64
	resumeMinRTTMs          int32
	rxPeakBps               float64
	lastActiveNs            atomic.Int64
	rxBytesWin              atomic.Uint64
	rxPktsWin               atomic.Uint64
	lastRxTuneNs            atomic.Int64
}

// PacedPacketConn wraps a net.PacketConn with a Hysteria/Brutal-inspired wire pacer:
//   - Pure KCP ACK/control frames bypass pacing completely (zero extra ACK RTT).
//   - Tracks live KCP PUSH sequence numbers per session and aggregates loss/pacing per remote IP.
//   - Supports per-IP negotiated bandwidth caps (min(server, client)) and overload self-protection
//     that gently steps down when sustained >55% loss indicates a hard-policer collapse, then
//     smoothly recovers once loss drops below 32%.
type PacedPacketConn struct {
	net.PacketConn
	batchConn       packetBatchConn
	targetBps       float64
	probeMaxBps     float64
	explicitMaxMbps int
	fecFactor       float64
	maxLoss         float64
	minBurst        float64
	segPayloadB     float64
	fecEnabled      bool
	autoFEC         bool
	autoTune        bool
	baseSndWnd      int
	baseRcvWnd      int
	fixedInterval   bool
	fixedACKNoDelay bool
	baseInterval    int
	baseResend      int
	dataShards      int
	parityShards    int
	shardSize       int
	maxFECPct       int
	fecDownWarmup   time.Duration
	fecDownStep     time.Duration
	fecIdleReset    time.Duration
	logf            atomic.Pointer[func(string, ...any)]

	peersMu     sync.RWMutex
	peers       map[string]*peerSession
	hosts       map[string]*hostPacer
	sharedHosts *HostPacerTable

	pacedPkts     atomic.Uint64
	bypassedACKs  atomic.Uint64
	prunedFECPkts atomic.Uint64
	closed        atomic.Bool
	doneCh        chan struct{}
}

// HostPacerTable allows multiple PacedPacketConn instances (e.g. all striped ClientPool
// slots dialing the same remote server IP) to share a single per-host Brutal token bucket,
// KCP admission bucket, delivery estimator, and adaptive FEC state so striped connections
// never multiply aggregate upstream bandwidth by stripe_conns.
type HostPacerTable struct {
	mu    sync.RWMutex
	hosts map[string]*hostPacer
}

func NewHostPacerTable() *HostPacerTable {
	return &HostPacerTable{hosts: make(map[string]*hostPacer)}
}

var paceTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		return t
	},
}

func waitPacingTimer(d time.Duration, doneCh <-chan struct{}) {
	t := paceTimerPool.Get().(*time.Timer)
	t.Reset(d)
	select {
	case <-t.C:
	case <-doneCh:
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}
	paceTimerPool.Put(t)
}

// WrapBrutalPacketConn wraps base with a Brutal wire pacer and/or adaptive FEC parity pruner
// when cfg.BandwidthMbps > 0 or cfg.AutoFECEnabled() is true.
// When neither is active, base is returned untouched with zero overhead.
func WrapBrutalPacketConn(base net.PacketConn, cfg config.KCPConfig) net.PacketConn {
	return WrapBrutalPacketConnShared(base, cfg, nil)
}

// WrapBrutalPacketConnShared wraps base like WrapBrutalPacketConn, sharing per-host pacing
// and adaptive FEC state across all PacedPacketConn instances bound to the same shared table.
func WrapBrutalPacketConnShared(base net.PacketConn, cfg config.KCPConfig, shared *HostPacerTable) net.PacketConn {
	autoFEC := cfg.AutoFECEnabled()
	autoTune := cfg.AutoTuneEnabled()
	if cfg.BandwidthMbps <= 0 && !autoFEC && !autoTune {
		return base
	}
	initMbps := float64(cfg.BandwidthMbps)
	if initMbps <= 0 && autoTune {
		initMbps = defaultAutoInitMbps
	}
	targetBps := initMbps * 1_000_000.0 / 8.0

	var probeMaxBps float64
	if cfg.MaxBandwidthMbps > 0 {
		probeMaxBps = float64(cfg.MaxBandwidthMbps) * 1_000_000.0 / 8.0
		if targetBps > probeMaxBps {
			targetBps = probeMaxBps
		}
	} else if autoTune {
		probeMaxBps = targetBps * 2.0
		if defMax := defaultAutoMaxMbps * 1_000_000.0 / 8.0; defMax > probeMaxBps {
			probeMaxBps = defMax
		}
		if hardMax := hardAutoCapMbps * 1_000_000.0 / 8.0; probeMaxBps > hardMax {
			probeMaxBps = hardMax
		}
	} else {
		probeMaxBps = targetBps
	}

	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0
	fecFactor := 1.0
	shardSize := 0
	maxFECPct := 0
	if fecEnabled {
		fecFactor = float64(cfg.DataShards+cfg.ParityShards) / float64(cfg.DataShards)
		shardSize = cfg.DataShards + cfg.ParityShards
		maxFECPct = (cfg.ParityShards*100 + cfg.DataShards - 1) / cfg.DataShards
	}
	maxLoss := cfg.BrutalMaxLoss
	if maxLoss <= 0 {
		maxLoss = config.DefaultBrutalMaxLoss
	}
	if maxLoss > 0.80 {
		maxLoss = 0.80
	}
	burstKB := cfg.BrutalBurstKB
	if burstKB <= 0 {
		burstKB = config.DefaultBrutalBurstKB
	}
	mtu := cfg.MTU
	if mtu <= kcpMinHeader {
		mtu = config.DefaultKCPMTU
	}

	_, baseInt, baseResend, _ := resolvedKCPNoDelay(cfg)
	baseSnd := cfg.SndWnd
	if baseSnd <= 0 {
		baseSnd = config.DefaultSndWnd
	}
	if baseSnd > maxSafeKCPWindow {
		baseSnd = maxSafeKCPWindow
	}
	baseRcv := cfg.RcvWnd
	if baseRcv <= 0 {
		baseRcv = config.DefaultRcvWnd
	}
	if baseRcv > maxSafeKCPWindow {
		baseRcv = maxSafeKCPWindow
	}

	bc, _ := base.(packetBatchConn)
	p := &PacedPacketConn{
		PacketConn:      base,
		batchConn:       bc,
		targetBps:       targetBps,
		probeMaxBps:     probeMaxBps,
		explicitMaxMbps: cfg.MaxBandwidthMbps,
		fecFactor:       fecFactor,
		maxLoss:         maxLoss,
		minBurst:        float64(burstKB * 1024),
		segPayloadB:     float64(mtu - kcpMinHeader),
		fecEnabled:      fecEnabled,
		autoFEC:         autoFEC,
		autoTune:        autoTune,
		baseSndWnd:      baseSnd,
		baseRcvWnd:      baseRcv,
		fixedInterval:   cfg.Interval > 0,
		fixedACKNoDelay: cfg.ACKNoDelay != nil,
		baseInterval:    baseInt,
		baseResend:      baseResend,
		dataShards:      cfg.DataShards,
		parityShards:    cfg.ParityShards,
		shardSize:       shardSize,
		maxFECPct:       maxFECPct,
		fecDownWarmup:   defaultFECDownWarmup,
		fecDownStep:     defaultFECDownStep,
		fecIdleReset:    defaultFECIdleReset,
		peers:           make(map[string]*peerSession),
		hosts:           make(map[string]*hostPacer),
		sharedHosts:     shared,
		doneCh:          make(chan struct{}),
	}
	go p.gcLoop()
	return p
}

func hostKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return h
	}
	return s
}

func wireOverheadForHost(hk string) int {
	if strings.Contains(hk, ":") {
		return wireOverheadIPv6
	}
	return wireOverheadIPv4
}

func (p *PacedPacketConn) frameOverheadFactor(hk string) float64 {
	if p.segPayloadB <= 0 {
		return 1.087
	}
	wirePkt := p.segPayloadB + float64(kcpMinHeader) + float64(wireOverheadForHost(hk))
	if p.fecEnabled {
		wirePkt += 8
	}
	return wirePkt / p.segPayloadB
}

func senderQueueCapForWire(wireBps float64) int {
	if wireBps <= 0 {
		return 0
	}
	q := int((wireBps * 0.008) / 1400.0)
	if q < 8 {
		q = 8
	}
	if q > 256 {
		q = 256
	}
	return q
}

func makeKCPBucket(appTargetBps float64, startEmpty bool) *ratelimit.Bucket {
	appBps := appTargetBps
	if appBps < 64*1024 {
		appBps = 64 * 1024
	}
	kcpCap := int64(appBps * 0.005)
	if kcpCap < 16*1024 {
		kcpCap = 16 * 1024
	}
	if kcpCap > 384*1024 {
		kcpCap = 384 * 1024
	}
	b := ratelimit.NewBucketWithRate(appBps, kcpCap)
	if startEmpty {
		b.TakeAvailable(kcpCap)
	}
	return b
}

func (p *PacedPacketConn) gcLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-2 * time.Minute).UnixNano()
			p.peersMu.Lock()
			for k, ps := range p.peers {
				if ps.lastActiveNs.Load() < cutoff {
					delete(p.peers, k)
				}
			}
			for hk, hp := range p.hosts {
				if hp.lastActiveNs.Load() < cutoff {
					hp.mu.Lock()
					empty := len(hp.sessions) == 0
					hp.mu.Unlock()
					if empty {
						delete(p.hosts, hk)
					}
				}
			}
			p.peersMu.Unlock()
		}
	}
}

// SetLogf sets an optional printf-style logger for adaptive FEC state transitions.
func (p *PacedPacketConn) SetLogf(fn func(string, ...any)) {
	if fn == nil {
		p.logf.Store(nil)
		return
	}
	p.logf.Store(&fn)
}

func (p *PacedPacketConn) logFECTransition(host string, oldPct, newPct int, reason string, loss float64) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || oldPct == newPct {
		return
	}
	// On gradual 1% scale-down, log the first drop (max->max-1) and every 5% milestone
	// (25%, 20%, 15%, 10%, 5%, 0%) to keep logs clean while remaining fully observable.
	if reason == "stable" && newPct != p.maxFECPct-1 && newPct%5 != 0 {
		return
	}
	(*fnPtr)("[auto-fec] host=%s fec=%d%%->%d%% (%s, loss=%.1f%%)", host, oldPct, newPct, reason, loss*100)
}

func (p *PacedPacketConn) maxFECPctForHost(hp *hostPacer) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC && hp != nil {
		if hp.extFEC.Load() {
			if extMaxFECPct > p.maxFECPct {
				return extMaxFECPct
			}
		} else if hp.dynamicFEC.Load() {
			if dynamicMaxFECPct > p.maxFECPct {
				return dynamicMaxFECPct
			}
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) tierForFECPct(pct int, dynamic bool) (tier uint8, ds, ps int) {
	if !dynamic || pct <= p.maxFECPct {
		return 0, p.dataShards, p.parityShards
	}
	if pct <= 40 {
		return 1, 20, 8
	}
	return 2, 20, 12
}

func (p *PacedPacketConn) tierForFECPctHost(hp *hostPacer, pct int) (tier uint8, ds, ps int) {
	if hp != nil && hp.extFEC.Load() {
		switch {
		case pct <= 0:
			return 0, p.dataShards, p.parityShards
		case pct <= 25:
			return 4, 40, 10
		case pct <= 45:
			return 5, 40, 18
		case pct <= 70:
			return 6, 40, 28
		default:
			return 7, 40, 38
		}
	}
	dyn := hp != nil && hp.dynamicFEC.Load()
	return p.tierForFECPct(pct, dyn)
}

func (p *PacedPacketConn) tierForSessionFECPct(caps uint8, pct int) (tier uint8, ds, ps int) {
	if caps&sessCapExt != 0 {
		switch {
		case pct <= 0:
			return 0, p.dataShards, p.parityShards
		case pct <= 25:
			return 4, 40, 10
		case pct <= 45:
			return 5, 40, 18
		case pct <= 70:
			return 6, 40, 28
		default:
			return 7, 40, 38
		}
	}
	if caps&sessCapDynamic != 0 {
		if pct > dynamicMaxFECPct {
			pct = dynamicMaxFECPct
		}
		return p.tierForFECPct(pct, true)
	}
	return 0, p.dataShards, p.parityShards
}

func (p *PacedPacketConn) maxFECPctForCaps(caps uint8) int {
	if !p.fecEnabled {
		return 0
	}
	if p.autoFEC {
		if caps&sessCapExt != 0 {
			if extMaxFECPct > p.maxFECPct {
				return extMaxFECPct
			}
		} else if caps&sessCapDynamic != 0 {
			if dynamicMaxFECPct > p.maxFECPct {
				return dynamicMaxFECPct
			}
		}
	}
	return p.maxFECPct
}

func (p *PacedPacketConn) tailLossPermilleLocked(hp *hostPacer) uint32 {
	if hp == nil {
		return 0
	}
	pct := int(hp.activeFECPct.Load())
	if pct <= 0 && !hp.peerRawLossValid && !hp.rxLossHasSample.Load() {
		return 0
	}
	if hp.peerRawLossValid && hp.peerRawLoss < 0.005 && pct == 0 {
		return 0
	}
	pLoss := 0.0
	switch {
	case hp.peerRawLossValid:
		pLoss = hp.peerRawLoss
	case hp.rxLossHasSample.Load():
		pLoss = hp.rxRawLossEWMA
	case hp.lossEWMA > 0:
		pLoss = hp.lossEWMA
	case pct > 0:
		pLoss = 0.15
	}
	if pct > 0 && !hp.peerRawLossValid {
		implied := float64(pct) / (100.0 + float64(pct)) * 0.70
		if implied > pLoss {
			pLoss = implied
		}
	}
	if pLoss < 0 {
		pLoss = 0
	} else if pLoss > 0.75 {
		pLoss = 0.75
	}
	return uint32(pLoss*1000.0 + 0.5)
}

func (p *PacedPacketConn) fecShardsForTier(tier uint8) (ds, ps int) {
	if tier > 0 {
		if d, pr, ok := kcp.DynamicFECTierShards(tier); ok {
			return d, pr
		}
	}
	return p.dataShards, p.parityShards
}

func (p *PacedPacketConn) fecFactorFor(fecPct int) float64 {
	return p.fecFactorForHost(nil, fecPct)
}

func (p *PacedPacketConn) fecFactorForHost(hp *hostPacer, fecPct int) float64 {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 1.0
	}
	maxPct := p.maxFECPctForHost(hp)
	if fecPct > maxPct {
		fecPct = maxPct
	}
	return 1.0 + float64(fecPct)/100.0
}

func (p *PacedPacketConn) parityShardsForPct(fecPct int) int {
	if !p.fecEnabled || p.dataShards <= 0 || fecPct <= 0 {
		return 0
	}
	_, ds, ps := p.tierForFECPct(fecPct, fecPct > p.maxFECPct)
	if fecPct > dynamicMaxFECPct {
		ds, ps = 40, 38
	}
	if ds <= 0 || ps <= 0 {
		return 0
	}
	// Round to nearest whole shard count for telemetry summary.
	n := (fecPct*ds + 50) / 100
	if n > ps {
		n = ps
	}
	return n
}

// shouldEmitParity determines whether parity shard parityIdx in FEC block groupIdx
// should be emitted at the current fractional FEC overhead percentage fecPct (0..maxFECPct).
// Uses deterministic uniform dithering so e.g. 27% on 10/3 emits shards 0 & 1 always and
// shard 2 in 7 out of every 10 groups — 100% compatible with standard kcp-go FEC decoders.
func (p *PacedPacketConn) shouldEmitParity(groupIdx uint32, parityIdx int, fecPct int) bool {
	return p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, p.dataShards, p.parityShards)
}

func (p *PacedPacketConn) shouldEmitParityShards(groupIdx uint32, parityIdx int, fecPct int, ds, ps int) bool {
	if !p.fecEnabled || ds <= 0 || ps <= 0 || fecPct <= 0 {
		return false
	}
	shardsX100 := fecPct * ds
	maxX100 := ps * 100
	if shardsX100 >= maxX100 {
		return parityIdx < ps
	}
	whole := shardsX100 / 100
	if parityIdx < whole {
		return true
	}
	if parityIdx > whole {
		return false
	}
	frac := uint64(shardsX100 % 100)
	if frac == 0 {
		return false
	}
	g := uint64(groupIdx)
	return ((g+1)*frac)/100 > (g*frac)/100
}

func (p *PacedPacketConn) desiredFECPct(loss float64) int {
	return p.desiredFECPctForMax(loss, p.maxFECPct)
}

func (p *PacedPacketConn) desiredFECPctForMax(loss float64, maxPct int) int {
	if !p.fecEnabled || maxPct <= 0 {
		return 0
	}
	if maxPct <= 30 {
		switch {
		case loss < 0.01:
			return 0
		case loss < 0.05:
			n := (maxPct + 2) / 3
			if n > maxPct {
				n = maxPct
			}
			return n
		case loss < 0.14:
			n := (maxPct*2 + 2) / 3
			if n > maxPct {
				n = maxPct
			}
			return n
		default:
			return maxPct
		}
	}
	// Dynamic multi-tier mapping (0% -> 10/3 [10..30%] -> 20/8 [40%] -> 20/12 [50..60%]):
	switch {
	case loss < 0.01:
		return 0
	case loss < 0.05:
		return 10
	case loss < 0.11:
		return 20
	case loss < 0.16:
		return 30
	case loss < 0.23:
		if maxPct < 40 {
			return maxPct
		}
		return 40
	case loss < 0.30:
		if maxPct < 50 {
			return maxPct
		}
		return 50
	default:
		return maxPct
	}
}

type fecChange struct {
	oldPct int
	newPct int
	reason string
	loss   float64
}

type autoTuneChange struct {
	oldMbps   float64
	newMbps   float64
	reason    string
	srttMs    int32
	delivMbps float64
	loss      float64
}

func (p *PacedPacketConn) logAutoTune(host string, chg autoTuneChange) {
	fnPtr := p.logf.Load()
	if fnPtr == nil || *fnPtr == nil || chg.reason == "" {
		return
	}
	(*fnPtr)("[auto-tune] host=%s target=%.0f->%.0f Mbps (%s, srtt=%dms, deliv=%.0f Mbps, loss=%.1f%%)",
		host, chg.oldMbps, chg.newMbps, chg.reason, chg.srttMs, chg.delivMbps, chg.loss*100)
}

func (p *PacedPacketConn) updateAckDupLocked(hp *hostPacer) {
	var loss float64
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	if hp.randomLossProven && hp.randomLossEst > loss {
		loss = hp.randomLossEst
	}
	if !hp.congested && hp.lossEWMA > loss {
		loss = hp.lossEWMA
	}
	switch {
	case loss >= 0.28:
		hp.ackDupCount.Store(2)
	case loss >= 0.15:
		hp.ackDupCount.Store(1)
	default:
		hp.ackDupCount.Store(0)
	}
}

func (p *PacedPacketConn) updateWireBpsLocked(hp *hostPacer) {
	p.updateAckDupLocked(hp)
	if p.autoTune && hp.bbrStarted {
		base := hp.effectiveTargetBps
		if hp.bbrState == bbrStartup && hp.startupCapBps > 0 {
			base = hp.startupCapBps
		}
		if base <= 0 {
			return
		}
		wire := base
		if hp.bbrState == bbrProbeBW && hp.probeSubState == probeUp && hp.probeGain > 1.0 {
			wire *= hp.probeGain
		} else if hp.bbrState == bbrProbeBW && hp.probeSubState == probeDown {
			wire *= 0.85
		} else if hp.bbrState != bbrStartup && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps {
			wire = hp.knownWireCapBps
		}
		if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
			wire *= hp.drainGain
			minWire := overloadFloorMbps * 1_000_000.0 / 8.0 * 0.75
			if wire < minWire {
				wire = minWire
			}
		}
		if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
			wire = hp.probeMaxBps
		}
		hp.wireBps = wire
		p.syncKCPBucketLocked(hp, false)
		return
	}
	if hp.effectiveTargetBps <= 0 {
		return
	}
	effLoss := hp.lossEWMA
	if effLoss > p.maxLoss {
		effLoss = p.maxLoss
	}
	if hp.congested || hp.policerCapActive || hp.knownWireCapBps > 0 || (p.autoTune && hp.hasCleanBaseline && effLoss > 0.03) {
		effLoss = 0
	}
	wire := hp.effectiveTargetBps / (1.0 - effLoss)
	if !hp.probingUp && hp.knownWireCapBps > 0 && wire > hp.knownWireCapBps {
		wire = hp.knownWireCapBps
	}
	if hp.drainGain > 0 && hp.drainGain < 1.0 && !hp.drainUntil.IsZero() {
		wire *= hp.drainGain
		minWire := overloadFloorMbps * 1_000_000.0 / 8.0 * 0.75
		if wire < minWire {
			wire = minWire
		}
	}
	if hp.explicitMax && hp.probeMaxBps > 0 && wire > hp.probeMaxBps {
		wire = hp.probeMaxBps
	}
	hp.wireBps = wire
	p.syncKCPBucketLocked(hp, false)
}

// armFECProbeLocked snapshots pre-escalation delivery, wire rate, and loss whenever
// auto_fec scales UP under active pacing so verifyFECProbeLocked can distinguish
// true random loss (parity lowers loss / raises delivery) from a bufferless hard
// policer (raising wire rate into the token bucket stalls/drops delivery).
func (p *PacedPacketConn) armFECProbeLocked(hp *hostPacer, now time.Time, prevPct int, preWireBps float64, sampleLoss float64, deliveredBps float64) {
	if hp.ceilingTargetBps <= 0 || preWireBps <= 0 {
		return
	}
	baseDeliv := deliveredBps
	if hp.deliveryEWMA > baseDeliv {
		baseDeliv = hp.deliveryEWMA
	}
	if baseDeliv <= 0 {
		return
	}
	baseLoss := hp.lossEWMA
	if sampleLoss > baseLoss {
		baseLoss = sampleLoss
	}
	hp.fecProbeActive = true
	hp.fecProbePrevPct = prevPct
	hp.fecProbeBaseDeliv = baseDeliv
	hp.fecProbeBaseWire = preWireBps
	hp.fecProbeBaseLoss = baseLoss
	hp.fecProbeAt = now
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
}

// verifyFECProbeLocked checks whether a recent FEC scale-up actually reduced
// residual KCP loss or lifted ACKed goodput. If 2 consecutive post-settle bulk
// windows show stalled/falling delivery and unimproved loss while wire rate is
// over-driving the path (bufferless hard policer), it immediately rolls back FEC
// and locks knownWireCapBps below the inferred port ceiling.
func (p *PacedPacketConn) verifyFECProbeLocked(hp *hostPacer, now time.Time, sampleLoss float64, deliveredBps float64, curTxBps float64, isBulkWindow bool, floorBps float64, hasSessTelemetry bool) (fecChg fecChange, tuneChg autoTuneChange) {
	if hp.fecPinPct >= 0 {
		return fecChg, tuneChg
	}
	if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
		hp.fecPolicerCapUntil = time.Time{}
		hp.fecPolicerCapPct = 0
		hp.policerCapActive = false
	}
	if !hp.fecProbeActive {
		return fecChg, tuneChg
	}
	if now.Sub(hp.fecProbeAt) > 6*time.Second {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		return fecChg, tuneChg
	}
	settleDur := 250 * time.Millisecond
	if hp.lastSRTTMs > 0 {
		if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > settleDur {
			settleDur = srttDur
		}
	}
	if settleDur > 750*time.Millisecond {
		settleDur = 750 * time.Millisecond
	}
	if now.Sub(hp.fecProbeAt) < settleDur {
		return fecChg, tuneChg
	}
	if !isBulkWindow || deliveredBps <= 0 {
		return fecChg, tuneChg
	}
	hp.fecProbeWindows++

	// Pass (genuine random loss): parity clearly lifted goodput, or eliminated loss
	// without losing goodput, or sharply cut loss into a healthy <20% regime.
	if deliveredBps >= hp.fecProbeBaseDeliv*1.06 ||
		(sampleLoss < 0.04 && deliveredBps >= hp.fecProbeBaseDeliv*0.90) ||
		(hp.fecProbeBaseLoss > 0 && sampleLoss <= hp.fecProbeBaseLoss*0.72 && sampleLoss < 0.20 && deliveredBps >= hp.fecProbeBaseDeliv*0.95) {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		return fecChg, tuneChg
	}

	// Failure (over-bandwidth hard policer): actively pushing past delivered rate,
	// wire rate rose without delivery gain (or parity displaced goodput), and loss remained high.
	delivStalled := deliveredBps <= hp.fecProbeBaseDeliv*1.02 &&
		(hp.deliveryEWMA <= 0 || hp.deliveryEWMA <= hp.fecProbeBaseDeliv*1.04)
	lossUnimproved := (sampleLoss >= 0.08 && sampleLoss >= hp.fecProbeBaseLoss*0.88) ||
		(sampleLoss >= 0.25 && deliveredBps <= hp.fecProbeBaseDeliv*0.98)
	if hp.knownWireCapBps > 0 && hp.wireBps <= hp.knownWireCapBps*1.01 {
		delivStalled = deliveredBps < hp.fecProbeBaseDeliv*0.85
		lossUnimproved = sampleLoss >= hp.fecProbeBaseLoss*0.92
	}
	wireOverdriven := hp.wireBps > deliveredBps*1.35 &&
		curTxBps > deliveredBps*1.10 &&
		(hp.wireBps >= hp.fecProbeBaseWire*1.03 || deliveredBps < hp.fecProbeBaseDeliv*0.95)

	if delivStalled && lossUnimproved && wireOverdriven {
		hp.fecProbeBadWindows++
		if hp.fecProbeBadWindows < 2 {
			return fecChg, tuneChg
		}
		curPct := int(hp.activeFECPct.Load())
		rollbackPct := hp.fecProbePrevPct
		if rollbackPct > p.maxFECPct {
			rollbackPct = p.maxFECPct
		}
		if rollbackPct > 20 {
			rollbackPct = 20
		}
		if rollbackPct < 0 {
			rollbackPct = 0
		}
		p.setActiveFECLocked(hp, rollbackPct)
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
		hp.fecProbeBadWindows = 0
		hp.fecUpStreak = 0
		hp.cleanBulkStreak = 0
		hp.fecFloorPct = 0
		hp.fecFloorUntil = time.Time{}
		hp.fecWarmupDone = true
		hp.fecDownSince = now
		hp.fecPolicerCapPct = rollbackPct
		hp.fecPolicerCapUntil = now.Add(15 * time.Second)
		hp.policerCapActive = true
		hp.fecHoldUntil = now.Add(3 * time.Second)
		hp.cruiseUntil = now.Add(1500 * time.Millisecond)
		hp.probingUp = false
		hp.plateauStreak = 0
		hp.kneeStreak = 0

		// Estimate safe wire cap from pre-collapse smoothed delivery (not the
		// post-collapse trough) without multiplying by fecFac so wireBps drops
		// strictly below the hard policer and loss clears to 0% immediately.
		estDeliv := hp.deliveryEWMA
		if hp.fecProbeBaseDeliv > estDeliv {
			estDeliv = hp.fecProbeBaseDeliv
		}
		if estDeliv <= 0 {
			estDeliv = deliveredBps
		}
		// Convert smoothed pre-collapse goodput into wire rate at the rolled-back FEC tier
		// with 0.92 margin (and L2/L3/L4/TLS framing when backed by KCP session telemetry).
		rollbackFecFac := p.fecFactorForHost(hp, rollbackPct)
		estWireCap := estDeliv * rollbackFecFac * 0.92
		if hasSessTelemetry {
			estWireCap *= p.frameOverheadFactor(hp.hostKey)
		}
		if hp.fecProbeBaseWire > 0 && estWireCap > hp.fecProbeBaseWire*0.85 {
			estWireCap = hp.fecProbeBaseWire * 0.85
		}
		minWireCap := floorBps * rollbackFecFac
		if estWireCap < minWireCap {
			estWireCap = minWireCap
		}
		hp.knownWireCapBps = estWireCap

		oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
		newTarget := estWireCap
		if maxDrop := hp.effectiveTargetBps * 0.92; newTarget > maxDrop {
			newTarget = maxDrop
		}
		if newTarget < floorBps {
			newTarget = floorBps
		}
		if newTarget < hp.effectiveTargetBps {
			hp.effectiveTargetBps = newTarget
		}
		if hp.maxDeliveredBps == 0 || estDeliv < hp.maxDeliveredBps {
			hp.maxDeliveredBps = estDeliv
		}
		if hp.lossEWMA > 0.01 {
			hp.lossEWMA = 0.01
		}
		if hp.tokens > 0 {
			hp.tokens = 0
		}
		p.updateWireBpsLocked(hp)
		p.syncKCPBucketLocked(hp, true)
		newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
		hp.lastLoggedTargetMbps = newMbps

		if curPct != rollbackPct {
			fecChg = fecChange{oldPct: curPct, newPct: rollbackPct, reason: "policer-rollback", loss: sampleLoss}
		}
		if newMbps < oldMbps-0.5 {
			tuneChg = autoTuneChange{
				oldMbps: oldMbps, newMbps: newMbps, reason: "policer-rollback",
				srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
			}
		}
		return fecChg, tuneChg
	}

	// Ambiguous window: clear bad streak and retire probe after 4 post-settle bulk windows.
	hp.fecProbeBadWindows = 0
	if hp.fecProbeWindows >= 4 {
		hp.fecProbeActive = false
		hp.fecProbeWindows = 0
	}
	return fecChg, tuneChg
}

func (p *PacedPacketConn) updateAutoFECLocked(hp *hostPacer, now time.Time, sampleLoss float64, allowScaleDown bool, srttInflated bool, isBulkWindow bool) (chg fecChange) {
	if !p.autoFEC || hp.fecPinPct >= 0 {
		return chg
	}
	cur := int(hp.activeFECPct.Load())
	maxPct := p.maxFECPctForHost(hp)
	if !hp.fecPolicerCapUntil.IsZero() && now.Before(hp.fecPolicerCapUntil) && maxPct > hp.fecPolicerCapPct {
		maxPct = hp.fecPolicerCapPct
	}
	// Extended K=40 binomial-confidence FEC path when peer negotiated capExtFEC and sends fresh OOB raw loss.
	if hp.extFEC.Load() && hp.peerRawLossValid && !hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) <= 5*time.Second &&
		!hp.policerCapActive && !hp.fecProbeActive && isBulkWindow && hp.winNew >= 16 {
		pPhys := hp.peerRawLoss
		if hp.peerSteadyHasSample {
			pPhys = hp.peerSteadyLoss
		}
		if hp.fate.HasDown(now) && hp.randomLossProven && pPhys > hp.randomLossEst+0.12 {
			pPhys = hp.randomLossEst
		}
		congestedGate := srttInflated || hp.congested
		allowUrgentUp := pPhys >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp
		if congestedGate && !allowUrgentUp {
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
			return chg
		}
		if cur == 0 && pPhys < 0.015 && sampleLoss < 0.01 {
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
			return chg
		}
		if !congestedGate && pPhys < 0.008 && sampleLoss < 0.008 && hp.lossEWMA < 0.008 {
			hp.fecExtUpStreak = 0
			if allowScaleDown && cur > 0 {
				hp.fecExtDownStreak++
				if hp.fecExtDownStreak >= 2 {
					next := cur - 15
					if next < 0 {
						next = 0
					}
					p.setActiveFECLocked(hp, next)
					hp.fecExtDownStreak = 0
					hp.fecDownSince = now
					hp.fecWarmupDone = true
					if next == 0 {
						hp.fecColdFastConverge = false
					}
					return fecChange{oldPct: cur, newPct: next, reason: "ext-clean", loss: pPhys}
				}
			} else {
				hp.fecExtDownStreak = 0
			}
			return chg
		}
		nP := kcp.MinFECParityForConfidence(40, pPhys, 0.96, 38)
		wantPct := (nP*100 + 39) / 40
		if wantPct < 5 && pPhys >= 0.005 {
			wantPct = 5
		}
		if sampleLoss >= 0.08 && hp.lossEWMA >= 0.08 {
			wantPct += 5
		}
		if !hp.peerSteadyHasSample && wantPct > 60 {
			wantPct = 60
		}
		if wantPct > maxPct {
			wantPct = maxPct
		}
		if wantPct > cur {
			hp.fecExtDownStreak = 0
			if wantPct < cur+5 && cur >= 10 {
				hp.fecExtUpStreak = 0
				return chg
			}
			hp.fecExtUpStreak++
			if (wantPct >= cur+15 && (hp.randomLossProven || (cur > 0 && hp.bbrState == bbrStartup && hp.peerSteadyHasSample))) || hp.fecExtUpStreak >= 2 {
				p.setActiveFECLocked(hp, wantPct)
				hp.fecExtUpStreak = 0
				hp.fecColdFastConverge = false
				hp.fecDownSince = time.Time{}
				hp.fecWarmupDone = false
				return fecChange{oldPct: cur, newPct: wantPct, reason: "ext-loss", loss: pPhys}
			}
			return chg
		}
		hp.fecExtUpStreak = 0
		if !congestedGate && wantPct < cur-5 && allowScaleDown {
			hp.fecExtDownStreak++
			if hp.fecExtDownStreak >= 3 {
				// Step down smoothly (at most 15% per confirmed ext-down cycle) to
				// avoid wild swings like 80% -> 5% -> 45% across consecutive bursts.
				nextPct := wantPct
				if cur-nextPct > 15 {
					nextPct = cur - 15
				}
				p.setActiveFECLocked(hp, nextPct)
				hp.fecExtDownStreak = 0
				hp.fecDownSince = now
				hp.fecWarmupDone = true
				return fecChange{oldPct: cur, newPct: nextPct, reason: "ext-down", loss: pPhys}
			}
			return chg
		}
		hp.fecExtDownStreak = 0
		return chg
	}
	// Never escalate into high-redundancy dynamic tiers (>base 30%) unless:
	//  - we are in a real sustained bulk transfer (isBulkWindow && winNew >= 32, NOT an EOF tail-drain
	//    or connection-reset window where winNew == 0 yields artificial 99%-100% retrans ratios), AND
	//  - queueing delay / policer overload is absent (congested ports need rate backoff, not 60% parity),
	//    unless random physical loss >= 12% is proven by phaseFate.
	provenLossy := hp.randomLossProven && hp.randomLossEst >= 0.12 && hp.bbrState != bbrDrain && !hp.probingUp && !hp.policerCapActive && !hp.fecProbeActive
	if maxPct > p.maxFECPct && (((srttInflated || hp.overloadStreak > 0 || hp.kneeStreak > 0) && !provenLossy) || !isBulkWindow || hp.winNew < 32) {
		maxPct = p.maxFECPct
	}
	upLoss := hp.lossEWMA
	if sampleLoss > upLoss {
		upLoss = sampleLoss
	}

	// 1. Post-FEC KCP packet loss detected (>=1%): scale UP, capped at maxFECPctForHost
	//    (30% for legacy 10/3 peers, up to 60% [20/12] when capDynamicFEC is negotiated).
	//    When auto_tune is probing a proven clean link (or draining right after a policer-knee
	//    backoff), suppress FEC scale-up so probe-induced policer drops do not multiply wire rate.
	if upLoss >= 0.01 && cur < maxPct {
		if ((srttInflated || hp.congested) && !provenLossy) || hp.fecProbeActive {
			return chg
		}
		if p.autoTune && hp.hasCleanBaseline && (!isBulkWindow || hp.probingUp || (!hp.fecHoldUntil.IsZero() && now.Before(hp.fecHoldUntil))) {
			return chg
		}
		// Require smoothed EWMA loss (not a single-window tail spike) to authorize >base 30% tiers.
		tierLoss := upLoss
		if cur >= p.maxFECPct {
			tierLoss = hp.lossEWMA
		}
		wantUp := p.desiredFECPctForMax(tierLoss, maxPct)
		// On unconstrained high-BDP links (no learned wire cap), >=11% residual KCP loss
		// while already at 30% (10/3) FEC indicates ~20% physical loss; stepping to 40% (20/8)
		// cuts RS block decode failures ~3x and eliminates StripedConn HoL stalls.
		if cur == p.maxFECPct && maxPct >= 40 && hp.knownWireCapBps == 0 && hp.lossEWMA >= 0.095 && wantUp < 40 {
			wantUp = 40
		}
		if cur < p.maxFECPct {
			if wantUp < cur+5 {
				wantUp = cur + 5
			}
			// Never jump directly past base 30% on a single transient spike; require sustained EWMA >= 16%.
			if wantUp > p.maxFECPct && hp.lossEWMA < 0.16 {
				wantUp = p.maxFECPct
			}
		} else if wantUp <= cur {
			// Already at >=base 30% (10/3): do NOT escalate into high-redundancy Tier 1/2
			// (40%/50%/60%) unless smoothed EWMA loss genuinely exceeds that tier's threshold.
			hp.fecUpStreak = 0
			return chg
		}
		if wantUp > maxPct {
			wantUp = maxPct
		}
		hp.fecUpStreak++
		hp.cleanBulkStreak = 0
		hp.fecColdFastConverge = false
		hp.fecDownSince = time.Time{}
		hp.fecWarmupDone = false
		// Fast scale-up: immediate jump up to base 30% on heavy spike (>=14%) before clean baseline;
		// escalating ABOVE base 30% into 20/8 (40%) or 20/12 (60%) always requires >=2 consecutive
		// bulk windows (~500ms) of sustained loss so EOF tails / brief bursts never waste 60% parity.
		instantJump := cur < p.maxFECPct && sampleLoss >= 0.14 && (!p.autoTune || !hp.hasCleanBaseline)
		if instantJump || hp.fecUpStreak >= 2 {
			if instantJump {
				wantUp = p.maxFECPct
			}
			p.setActiveFECLocked(hp, wantUp)
			hp.fecUpStreak = 0
			floor := cur + 10
			if floor > 20 && maxPct <= 30 {
				floor = 20
			} else if floor > 30 {
				floor = 30
			}
			if floor > maxPct {
				floor = maxPct
			}
			if floor > hp.fecFloorPct {
				hp.fecFloorPct = floor
			}
			hp.fecFloorUntil = now.Add(60 * time.Second)
			return fecChange{oldPct: cur, newPct: wantUp, reason: "loss", loss: tierLoss}
		}
		return chg
	}

	fastFloor := 0
	if !hp.fecFloorUntil.IsZero() && now.Before(hp.fecFloorUntil) {
		fastFloor = hp.fecFloorPct
	} else {
		hp.fecFloorPct = 0
	}

	// 1b. High-rate lossless optimized route fast scale-down:
	//     after >=500ms (2x >=128 PUSH pkt windows) of <0.3% loss and stable RTT,
	//     step down 10% per 250ms window (30% -> 20% -> 10% -> 0% in ~1.25s),
	//     respecting fecFloorPct if real burst loss recently forced a snap-back.
	if p.autoTune && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep &&
		allowScaleDown && hp.winNew >= 128 && sampleLoss < 0.003 && hp.lossEWMA < 0.003 && !srttInflated && cur > fastFloor {
		hp.fecUpStreak = 0
		hp.cleanBulkStreak++
		if hp.cleanBulkStreak >= 2 {
			next := cur - 10
			if next < fastFloor {
				next = fastFloor
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			hp.fecWarmupDone = true
			if next == 0 {
				hp.fecColdFastConverge = false
			}
			return fecChange{oldPct: cur, newPct: next, reason: "clean-fast", loss: hp.lossEWMA}
		}
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
		}
		return chg
	}
	hp.cleanBulkStreak = 0

	// 2. Sustained continuous lossless traffic (<1%):
	//    - Cold-start without memory (fecColdFastConverge): 3s warm-up, then -5%/1s fast convergence.
	//    - Normal mode: hold for fecDownWarmup (default 10s), then step DOWN smoothly by 1% every
	//      fecDownStep (default 2s) down to 0% (10/0).
	if allowScaleDown && sampleLoss < 0.01 && hp.lossEWMA < 0.01 && cur > 0 {
		hp.fecUpStreak = 0
		if hp.fecDownSince.IsZero() {
			hp.fecDownSince = now
			return chg
		}
		warmup := p.fecDownWarmup
		stepDur := p.fecDownStep
		stepDelta := 1
		reason := "stable"
		if hp.fecColdFastConverge && p.fecDownWarmup == defaultFECDownWarmup && p.fecDownStep == defaultFECDownStep {
			warmup = 3 * time.Second
			stepDur = 1 * time.Second
			stepDelta = 5
			reason = "cold-converge"
		}
		if !hp.fecWarmupDone {
			if warmup > 0 && now.Sub(hp.fecDownSince) < warmup {
				return chg
			}
			hp.fecWarmupDone = true
			if warmup > 0 {
				hp.fecDownSince = now
				return chg
			}
		}
		if stepDur <= 0 {
			stepDur = defaultFECDownStep
		}
		if now.Sub(hp.fecDownSince) >= stepDur {
			next := cur - stepDelta
			if next < 0 {
				next = 0
			}
			p.setActiveFECLocked(hp, next)
			hp.fecDownSince = now
			if next == 0 {
				hp.fecColdFastConverge = false
			}
			return fecChange{oldPct: cur, newPct: next, reason: reason, loss: hp.lossEWMA}
		}
		return chg
	}

	// 3. Otherwise (sparse/intermittent traffic, loss at max, or already at 0%): reset streaks/timers.
	hp.fecUpStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	return chg
}

// applySessionFECLocked applies active FEC parameters clamped strictly to sess's
// own negotiated capabilities so mixed-version clients sharing a NAT IP never receive
// unsupported wire markers (e.g. K=40 tiers or 0xf4 tail parity).
func (p *PacedPacketConn) applySessionFECLocked(hp *hostPacer, sess *kcp.UDPSession, pct int, tailP uint32) {
	caps := hp.sessCaps[sess]
	sessMax := p.maxFECPctForCaps(caps)
	sessPct := pct
	if sessPct < 0 {
		sessPct = 0
	}
	if sessPct > sessMax {
		sessPct = sessMax
	}
	hasDyn := caps&(sessCapDynamic|sessCapExt) != 0
	hasTail := caps&sessCapTail != 0
	tier, ds, _ := p.tierForSessionFECPct(caps, sessPct)
	sess.SetFECBypassMarker(hasDyn)
	sess.SetFECParitySkip(p.autoFEC && sessPct == 0)
	sess.SetDynamicFECTier(tier)
	sess.SetFECTailFlush(hasTail)
	sess.SetFECTailLossPermille(tailP)
	if ds > 0 && sessPct > 0 {
		sess.SetHARQSentParityHint((ds*sessPct + 99) / 100)
	} else {
		sess.SetHARQSentParityHint(0)
	}
}

func (p *PacedPacketConn) syncHostCapFlagsLocked(hp *hostPacer) {
	var union uint8
	for s := range hp.sessions {
		union |= hp.sessCaps[s]
	}
	hp.dynamicFEC.Store(union&(sessCapDynamic|sessCapExt) != 0)
	hp.extFEC.Store(union&sessCapExt != 0)
	hp.tailFEC.Store(union&sessCapTail != 0)
	maxPct := p.maxFECPctForHost(hp)
	curPct := int(hp.activeFECPct.Load())
	if curPct > maxPct {
		p.setActiveFECLocked(hp, maxPct)
	}
}

// setActiveFECLocked updates the host's active FEC overhead percentage and synchronizes
// zero-compute parity skipping (0%), dynamic RS tier (10/3, 20/8, 20/12, or 40/10..40/38),
// and shortened-RS tail loss estimate across all registered KCP sessions for this host.
func (p *PacedPacketConn) setActiveFECLocked(hp *hostPacer, pct int) {
	maxPct := p.maxFECPctForHost(hp)
	if pct < 0 {
		pct = 0
	}
	if pct > maxPct {
		pct = maxPct
	}
	hp.activeFECPct.Store(int32(pct))
	tailP := p.tailLossPermilleLocked(hp)
	for sess := range hp.sessions {
		p.applySessionFECLocked(hp, sess, pct, tailP)
	}
}

func (p *PacedPacketConn) resetIdleFECLocked(hp *hostPacer, now time.Time) (chg fecChange) {
	if !p.autoFEC || hp.fecPinPct >= 0 || p.fecIdleReset <= 0 || hp.lastFlowAt.IsZero() {
		return chg
	}
	if now.Sub(hp.lastFlowAt) < p.fecIdleReset {
		return chg
	}
	oldPct := int(hp.activeFECPct.Load())
	if oldPct < p.maxFECPct {
		p.setActiveFECLocked(hp, p.maxFECPct)
	}
	hp.fecUpStreak = 0
	hp.fecExtUpStreak = 0
	hp.fecExtDownStreak = 0
	hp.cleanBulkStreak = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecDownSince = time.Time{}
	hp.fecWarmupDone = false
	hp.peerRawLossValid = false
	hp.peerRawLastAt = time.Time{}
	hp.peerWinInit = false
	hp.peerSteadyInit = false
	hp.peerSteadyHasSample = false
	hp.peerSteadyLoss = 0
	hp.lastFlowAt = time.Time{}
	hp.lastFlowNs.Store(0)
	hp.winNew = 0
	hp.winRetrans = 0
	hp.winStart = now
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	if oldPct < p.maxFECPct {
		return fecChange{oldPct: oldPct, newPct: p.maxFECPct, reason: "idle", loss: hp.lossEWMA}
	}
	return chg
}

func (p *PacedPacketConn) newHostPacerLocked(hk string, now time.Time) *hostPacer {
	initWire := 0.0
	var kcpBucket *ratelimit.Bucket
	var kcpBucketBps float64
	if p.targetBps > 0 {
		// p.targetBps is a true Ethernet wire-rate budget (framing + FEC + retransmits).
		initWire = p.targetBps
		frameFac := p.frameOverheadFactor(hk)
		fecFac := p.fecFactor
		if fecFac <= 0 {
			fecFac = 1.0
		}
		kcpBucketBps = initWire / (fecFac * frameFac * 1.03)
		kcpBucket = makeKCPBucket(kcpBucketBps, false)
	}
	initAppliedWnd := p.baseSndWnd
	if p.autoTune {
		initAppliedWnd = 0
	}
	hp := &hostPacer{
		hostKey:            hk,
		ceilingTargetBps:   p.targetBps,
		effectiveTargetBps: p.targetBps,
		probeMaxBps:        p.probeMaxBps,
		explicitMax:        p.explicitMaxMbps > 0,
		tokens:             p.burstFor(initWire),
		lastRefill:         now,
		winStart:           now,
		winStartFECPct:     p.maxFECPct,
		fecPinPct:          -1,
		appliedWnd:         initAppliedWnd,
		appliedRcvWnd:      p.baseRcvWnd,
		appliedInterval:    p.baseInterval,
		appliedACKNoDelay:  !p.fixedACKNoDelay && p.autoTune,
		wireBps:            initWire,
		kcpBucket:          kcpBucket,
		kcpBucketBps:       kcpBucketBps,
		sessions:           make(map[*kcp.UDPSession]struct{}),
		sessTelemetry:      make(map[*kcp.UDPSession]kcp.SessionTelemetry),
		sessCaps:           make(map[*kcp.UDPSession]uint8),
	}
	hp.activeFECPct.Store(int32(p.maxFECPct))
	hp.rxObservedFECPct.Store(-1)
	hp.lastActiveNs.Store(now.UnixNano())
	return hp
}

// EnableSessionFECCaps records negotiated dynamic/extended/tail FEC capabilities
// strictly on sess (never leaking unsupported wire markers onto other sessions
// sharing the same remote IP), updates host summary flags, and configures sess.
func (p *PacedPacketConn) EnableSessionFECCaps(addr net.Addr, sess *kcp.UDPSession, dynamic, ext, tail bool) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || sess == nil {
		return
	}
	var add uint8
	if dynamic {
		add |= sessCapDynamic
	}
	if ext {
		add |= sessCapDynamic | sessCapExt
	}
	if tail {
		add |= sessCapDynamic | sessCapTail
	}
	if add == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	var (
		apply   bool
		hasDyn  bool
		hasTail bool
		skip    bool
		tier    uint8
		tailP   uint32
	)
	hp.mu.Lock()
	if _, ok := hp.sessions[sess]; ok {
		caps := hp.sessCaps[sess] | add
		hp.sessCaps[sess] = caps
		p.syncHostCapFlagsLocked(hp)
		pct := int(hp.activeFECPct.Load())
		sessMax := p.maxFECPctForCaps(caps)
		if pct > sessMax {
			pct = sessMax
		}
		hasDyn = caps&(sessCapDynamic|sessCapExt) != 0
		hasTail = caps&sessCapTail != 0
		skip = p.autoFEC && pct == 0
		tier, _, _ = p.tierForSessionFECPct(caps, pct)
		tailP = p.tailLossPermilleLocked(hp)
		apply = true
	}
	hp.mu.Unlock()
	if apply {
		sess.SetFECBypassMarker(hasDyn)
		sess.SetFECParitySkip(skip)
		sess.SetDynamicFECTier(tier)
		sess.SetFECTailFlush(hasTail)
		sess.SetFECTailLossPermille(tailP)
	}
}

// SessionMaxFECPct returns the upper FEC ceiling (%) negotiated specifically for sess.
func (p *PacedPacketConn) SessionMaxFECPct(addr net.Addr, sess *kcp.UDPSession) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	if sess == nil {
		return p.HostMaxFECPct(addr)
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return p.maxFECPct
	}
	hp.mu.Lock()
	caps := hp.sessCaps[sess]
	hp.mu.Unlock()
	return p.maxFECPctForCaps(caps)
}

func (p *PacedPacketConn) enableHostCapBits(addr net.Addr, bits uint8) {
	if !p.fecEnabled || !p.autoFEC || addr == nil || bits == 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	var sessBuf [8]*kcp.UDPSession
	var capsBuf [8]uint8
	nSess := 0
	var pct int
	var tailP uint32
	hp.mu.Lock()
	if len(hp.sessions) == 0 {
		if bits&(sessCapDynamic|sessCapExt) != 0 {
			hp.dynamicFEC.Store(true)
		}
		if bits&sessCapExt != 0 {
			hp.extFEC.Store(true)
		}
		if bits&sessCapTail != 0 {
			hp.tailFEC.Store(true)
		}
		hp.mu.Unlock()
		return
	}
	for s := range hp.sessions {
		hp.sessCaps[s] |= bits
		if nSess < len(sessBuf) {
			sessBuf[nSess] = s
			capsBuf[nSess] = hp.sessCaps[s]
			nSess++
		}
	}
	p.syncHostCapFlagsLocked(hp)
	pct = int(hp.activeFECPct.Load())
	tailP = p.tailLossPermilleLocked(hp)
	hp.mu.Unlock()
	for i := 0; i < nSess; i++ {
		caps := capsBuf[i]
		sessMax := p.maxFECPctForCaps(caps)
		sessPct := pct
		if sessPct > sessMax {
			sessPct = sessMax
		}
		tier, _, _ := p.tierForSessionFECPct(caps, sessPct)
		sessBuf[i].SetFECBypassMarker(caps&(sessCapDynamic|sessCapExt) != 0)
		sessBuf[i].SetFECParitySkip(p.autoFEC && sessPct == 0)
		sessBuf[i].SetDynamicFECTier(tier)
		sessBuf[i].SetFECTailFlush(caps&sessCapTail != 0)
		sessBuf[i].SetFECTailLossPermille(tailP)
	}
}

// EnableHostDynamicFEC unlocks multi-tier dynamic FEC (0% [0x03f1] <-> 10/3 <-> 20/8 [40%] <-> 20/12 [60%])
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostDynamicFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic)
}

// EnableHostExtFEC unlocks extended K=40 dynamic FEC tiers (40/10, 40/18, 40/28, 40/38 up to 95%)
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostExtFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapExt)
}

// EnableHostTailFEC enables 2ms silent tail-closing shortened-RS parity emission
// for the remote host's current sessions (or host-level state when no sessions are registered yet).
func (p *PacedPacketConn) EnableHostTailFEC(addr net.Addr) {
	p.enableHostCapBits(addr, sessCapDynamic|sessCapTail)
}

// AttachSessionOOB registers the receiver->sender OOB physical loss report handler on sess.
// Safe with respect to lock ordering because kcpInput invokes the callback before locking s.mutex.
func (p *PacedPacketConn) AttachSessionOOB(addr net.Addr, sess *kcp.UDPSession) {
	if !p.fecEnabled || sess == nil || addr == nil {
		return
	}
	ps := p.getPeer(addr)
	hp := ps.host
	_ = sess.SetOOBHandler(func(data []byte) {
		permille, _, rxExp, rxLost, ok := decodeLossReportOOB(data)
		if !ok {
			return
		}
		if permille > 750 {
			permille = 750
		}
		now := time.Now()
		var sessBuf [8]*kcp.UDPSession
		nSess := 0
		hp.mu.Lock()
		// Detect peer session restart (counter reset) or long silence so stale
		// peerSteadyLoss never freezes onto a previous session's loss rate.
		if hp.peerRawLossValid && (rxExp < hp.peerRawExp || (!hp.peerRawLastAt.IsZero() && now.Sub(hp.peerRawLastAt) > 10*time.Second)) {
			hp.peerWinInit = false
			hp.peerSteadyInit = false
			hp.peerSteadyHasSample = false
			hp.peerSteadyLoss = 0
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
		}
		hp.peerRawLoss = float64(permille) / 1000.0
		hp.peerRawLossValid = true
		hp.peerRawExp = rxExp
		hp.peerRawLost = rxLost
		hp.peerRawLastAt = now
		if !hp.peerWinInit {
			hp.peerWinInit = true
			hp.peerWinExp = rxExp
			hp.peerWinLost = rxLost
		}
		if !hp.peerSteadyInit {
			hp.peerSteadyInit = true
			hp.peerSteadyExp = rxExp
			hp.peerSteadyLost = rxLost
		}
		tailP := p.tailLossPermilleLocked(hp)
		p.updateAckDupLocked(hp)
		for s := range hp.sessions {
			sessBuf[nSess] = s
			nSess++
			if nSess == len(sessBuf) {
				break
			}
		}
		hp.mu.Unlock()
		for i := 0; i < nSess; i++ {
			sessBuf[i].SetFECTailLossPermille(tailP)
		}
	})
}

func (p *PacedPacketConn) maybeSendOOBLossReport(hp *hostPacer, nowNs int64) {
	if !p.fecEnabled || !hp.rxLossHasSample.Load() {
		return
	}
	lastSent := hp.lastOOBSentNs.Load()
	if lastSent > 0 && nowNs-lastSent < 50_000_000 {
		return
	}
	hp.mu.Lock()
	loss := hp.rxRawLossEWMA
	exp, lost := hp.rxLossTracker.Totals()
	permille := int32(loss*1000.0 + 0.5)
	if permille < 0 {
		permille = 0
	} else if permille > 750 {
		permille = 750
	}
	lastP := hp.lastOOBReportedPermille.Load()
	diff := permille - lastP
	if diff < 0 {
		diff = -diff
	}
	if lastSent > 0 && nowNs-lastSent < 100_000_000 && diff < 20 {
		hp.mu.Unlock()
		return
	}
	var target *kcp.UDPSession
	for s := range hp.sessions {
		target = s
		break
	}
	if target == nil {
		hp.mu.Unlock()
		return
	}
	hp.lastOOBSentNs.Store(nowNs)
	hp.lastOOBReportedPermille.Store(permille)
	hp.mu.Unlock()

	pkt := encodeLossReportOOB(uint16(permille), 0, exp, lost)
	_ = target.SendOOB(pkt[:])
}

// SeedHostResume applies Careful Resume hints (observed downlink Mbps, min RTT ms)
// for addr during BBR Startup.
func (p *PacedPacketConn) SeedHostResume(addr net.Addr, downBWMbps, minRTTMs int) {
	if !p.autoTune || addr == nil || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.resumeWireBps = float64(downBWMbps) * 1_000_000.0 / 8.0
	hp.resumeMinRTTMs = int32(minRTTMs)
	if hp.bbrStarted && hp.bbrState == bbrStartup && hp.startupBestDeliv == 0 {
		initBps := startupInitMbps * 1_000_000.0 / 8.0
		resumed := hp.resumeWireBps * 0.75
		if resumed < initBps {
			resumed = initBps
		}
		if hp.probeMaxBps > 0 && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		if hp.ceilingTargetBps > 0 && hp.explicitMax && resumed > hp.probeMaxBps {
			resumed = hp.probeMaxBps
		}
		hp.startupCapBps = resumed
		p.updateWireBpsLocked(hp)
	}
	hp.mu.Unlock()
}

// HostObservedPathResume returns the peak observed downlink wire bandwidth (Mbps)
// and minimum SRTT (ms) for persistent Careful Resume memory.
func (p *PacedPacketConn) HostObservedPathResume(addr net.Addr) (downBWMbps, minRTTMs int, ok bool) {
	if addr == nil {
		return 0, 0, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return 0, 0, false
	}
	hp.mu.Lock()
	rxPeak := hp.rxPeakBps
	minRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if rxPeak <= 0 || minRTT <= 0 {
		return 0, 0, false
	}
	bw := int(rxPeak*8.0/1_000_000.0 + 0.5)
	if bw < 10 {
		return 0, 0, false
	}
	return bw, int(minRTT), true
}

// HostMaxFECPct returns the active upper FEC ceiling (%) for addr (60% when dynamic multi-tier
// FEC is negotiated, otherwise the configured base maxFECPct such as 30%).
func (p *PacedPacketConn) HostMaxFECPct(addr net.Addr) int {
	if !p.fecEnabled {
		return 0
	}
	if addr == nil {
		return p.maxFECPct
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	return p.maxFECPctForHost(hp)
}

// SetHostInitialFECPct applies a negotiated initial FEC overhead percentage for addr.
// When fromMemory is true, the host immediately starts from the remembered level and
// skips the initial 10s warmup hold; when false (cold start), it enables faster initial
// lossless convergence after 3s while keeping full initial loss protection.
func (p *PacedPacketConn) SetHostInitialFECPct(addr net.Addr, pct int, fromMemory bool) int {
	if !p.fecEnabled || !p.autoFEC || addr == nil {
		return p.maxFECPct
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	maxPct := p.maxFECPctForHost(hp)
	oldPct := int(hp.activeFECPct.Load())
	if pct < 0 {
		pct = 0
	}
	if pct > maxPct {
		pct = maxPct
	}
	if hp.fecPinPct >= 0 {
		pct = hp.fecPinPct
		if pct > maxPct {
			pct = maxPct
		}
	}
	p.setActiveFECLocked(hp, pct)
	if fromMemory {
		hp.fecWarmupDone = true
		hp.fecColdFastConverge = false
		hp.fecDownSince = now
	} else {
		hp.fecWarmupDone = false
		hp.fecColdFastConverge = true
		hp.fecDownSince = time.Time{}
	}
	if hp.ceilingTargetBps > 0 {
		p.updateWireBpsLocked(hp)
	}
	hk := hp.hostKey
	loss := hp.lossEWMA
	hp.mu.Unlock()
	if fromMemory && oldPct != pct {
		p.logFECTransition(hk, oldPct, pct, "negotiated", loss)
	}
	return pct
}

// HostFECMemorySample returns the host's current local->remote (upPct) and observed
// remote->local (downPct) FEC percentages for client-side persistent node memory.
func (p *PacedPacketConn) HostFECMemorySample(addr net.Addr) (upPct int, downPct int, hasUp bool, hasDown bool) {
	if !p.fecEnabled || addr == nil {
		return 0, 0, false, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return 0, 0, false, false
	}
	if hp.lastFlowNs.Load() > 0 {
		upPct = int(hp.activeFECPct.Load())
		hasUp = true
	}
	if obs := int(hp.rxObservedFECPct.Load()); obs >= 0 {
		downPct = obs
		hasDown = true
	}
	return upPct, downPct, hasUp, hasDown
}

func (p *PacedPacketConn) getHostLocked(addr net.Addr, now time.Time) *hostPacer {
	hk := hostKey(addr)
	if hp, ok := p.hosts[hk]; ok {
		return hp
	}
	if p.sharedHosts != nil {
		p.sharedHosts.mu.Lock()
		hp, ok := p.sharedHosts.hosts[hk]
		if !ok {
			hp = p.newHostPacerLocked(hk, now)
			p.sharedHosts.hosts[hk] = hp
		}
		p.sharedHosts.mu.Unlock()
		p.hosts[hk] = hp
		return hp
	}
	hp := p.newHostPacerLocked(hk, now)
	p.hosts[hk] = hp
	return hp
}

func (p *PacedPacketConn) syncKCPBucketLocked(hp *hostPacer, force bool) {
	admit := hp.effectiveTargetBps
	if hp.wireBps > 0 {
		fecFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		frameFac := p.frameOverheadFactor(hp.hostKey)
		retransFrac := hp.retransEWMA
		if retransFrac < 0 {
			retransFrac = 0
		} else if retransFrac > 0.60 {
			retransFrac = 0.60
		}
		// Size application admission strictly inside wireBps after accounting for
		// FEC parity, L2/L3/L4/TLS framing overhead, and smoothed KCP retransmits.
		margin := 1.03
		if p.autoTune && hp.bbrStarted {
			margin = 1.01
		}
		admit = hp.wireBps * (1.0 - retransFrac) / (fecFac * frameFac * margin)
	}
	if admit <= 0 {
		return
	}
	if !force && hp.kcpBucketBps > 0 {
		diff := admit - hp.kcpBucketBps
		if diff < 0 {
			diff = -diff
		}
		if diff/hp.kcpBucketBps < 0.05 {
			return
		}
	}
	startEmpty := admit < hp.kcpBucketBps || hp.congested || (!hp.drainUntil.IsZero() && hp.drainGain > 0 && hp.drainGain < 1.0)
	hp.kcpBucket = makeKCPBucket(admit, startEmpty)
	hp.kcpBucketBps = admit
	nPipes := len(hp.sessions)
	if nPipes < 1 {
		nPipes = 1
	}
	qcap := senderQueueCapForWire(hp.wireBps) / nPipes
	if hp.wireBps > 0 && qcap < 4 {
		qcap = 4
	}
	for sess := range hp.sessions {
		sess.SetBucket(hp.kcpBucket)
		sess.SetSenderQueueCap(qcap)
	}
}

// RegisterKCPSession attaches a KCP session to its remote IP's shared admission bucket
// so negotiated bandwidth updates and overload self-protection apply live across all pipes.
func (p *PacedPacketConn) RegisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	ps := p.getPeer(addr)
	hp := ps.host

	hp.mu.Lock()
	hp.sessions[sess] = struct{}{}
	// Never inherit host-level dynamic/ext/tail FEC flags onto a new session before it negotiates ctrlOpCaps.
	hp.sessCaps[sess] = 0
	if p.autoTune && !hp.bbrStarted {
		hp.bbrStarted = true
		hp.bbrState = bbrStartup
		initBps := startupInitMbps * 1_000_000.0 / 8.0
		if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < initBps {
			initBps = hp.ceilingTargetBps
		}
		if hp.resumeWireBps > 0 {
			resumed := hp.resumeWireBps * 0.75
			if resumed < initBps {
				resumed = initBps
			}
			if hp.probeMaxBps > 0 && resumed > hp.probeMaxBps {
				resumed = hp.probeMaxBps
			}
			hp.startupCapBps = resumed
		} else {
			hp.startupCapBps = initBps
		}
		p.updateWireBpsLocked(hp)
	}
	b := hp.kcpBucket
	wireBps := hp.wireBps
	appliedWnd := hp.appliedWnd
	appliedInt := hp.appliedInterval
	appliedACKNoDelay := hp.appliedACKNoDelay
	sessionCount := len(hp.sessions)
	fecPct := int(hp.activeFECPct.Load())
	tailPermille := p.tailLossPermilleLocked(hp)
	hp.mu.Unlock()
	if b != nil {
		sess.SetBucket(b)
	}
	if wireBps > 0 {
		nPipes := sessionCount
		if nPipes < 1 {
			nPipes = 1
		}
		qcap := senderQueueCapForWire(wireBps) / nPipes
		if qcap < 4 {
			qcap = 4
		}
		sess.SetSenderQueueCap(qcap)
	}
	if p.autoFEC {
		sess.SetFECIdleReset(p.fecIdleReset)
		sess.SetFECBypassMarker(false)
		sess.SetFECParitySkip(fecPct == 0)
		sess.SetDynamicFECTier(0)
		sess.SetFECTailFlush(false)
		sess.SetFECTailLossPermille(tailPermille)
	}
	if p.autoTune {
		if appliedWnd > 0 && appliedWnd <= maxSafeKCPWindow {
			rcvWnd := appliedWnd
			if p.baseRcvWnd > rcvWnd {
				rcvWnd = p.baseRcvWnd
			}
			if rcvWnd < 8192 {
				rcvWnd = 8192
			}
			if rcvWnd > maxSafeKCPWindow {
				rcvWnd = maxSafeKCPWindow
			}
			sess.SetWindowSize(appliedWnd, rcvWnd)
		} else {
			coldSnd := 128
			if sessionCount > 1 {
				coldSnd = 128 / sessionCount
				if coldSnd < 64 {
					coldSnd = 64
				}
			}
			coldRcv := p.baseRcvWnd
			if coldRcv < 8192 {
				coldRcv = 8192
			}
			if coldRcv > maxSafeKCPWindow {
				coldRcv = maxSafeKCPWindow
			}
			sess.SetWindowSize(coldSnd, coldRcv)
		}
		if !p.fixedInterval && appliedInt > 0 && appliedInt != p.baseInterval {
			sess.SetNoDelay(1, appliedInt, p.baseResend, 1)
		}
		if !p.fixedACKNoDelay {
			sess.SetACKNoDelay(appliedACKNoDelay)
		}
	}
}

// UnregisterKCPSession detaches a closed KCP session from its host pacer.
func (p *PacedPacketConn) UnregisterKCPSession(addr net.Addr, sess *kcp.UDPSession) {
	if sess == nil {
		return
	}
	hk := hostKey(addr)
	p.peersMu.RLock()
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	if hp == nil {
		return
	}
	hp.mu.Lock()
	delete(hp.sessions, sess)
	delete(hp.sessTelemetry, sess)
	delete(hp.sessCaps, sess)
	p.syncHostCapFlagsLocked(hp)
	hp.mu.Unlock()
}

// SetHostTargetMbps updates the negotiated ceiling bandwidth for all sessions belonging
// to addr's remote IP (e.g. min(server_mbps, client_mbps) negotiated on tunnel startup).
func (p *PacedPacketConn) SetHostTargetMbps(addr net.Addr, mbps int) {
	if mbps <= 0 {
		return
	}
	newBps := float64(mbps) * 1_000_000.0 / 8.0
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	if hp.explicitMax && hp.probeMaxBps > 0 && newBps > hp.probeMaxBps {
		newBps = hp.probeMaxBps
	}
	if hp.ceilingTargetBps == newBps {
		hp.mu.Unlock()
		return
	}
	hp.ceilingTargetBps = newBps
	hp.effectiveTargetBps = newBps
	if !hp.explicitMax && p.autoTune {
		candMax := newBps * 2.0
		if defMax := defaultAutoMaxMbps * 1_000_000.0 / 8.0; defMax > candMax {
			candMax = defMax
		}
		if hardMax := hardAutoCapMbps * 1_000_000.0 / 8.0; candMax > hardMax {
			candMax = hardMax
		}
		hp.probeMaxBps = candMax
	}
	if hp.explicitMax && hp.probeMaxBps > 0 {
		if hp.ceilingTargetBps > hp.probeMaxBps {
			hp.ceilingTargetBps = hp.probeMaxBps
		}
		if hp.effectiveTargetBps > hp.probeMaxBps {
			hp.effectiveTargetBps = hp.probeMaxBps
		}
	}
	if p.autoTune && hp.bbrStarted && hp.bbrState == bbrStartup {
		if hp.startupCapBps > newBps {
			hp.startupCapBps = newBps
		}
		if hp.explicitMax && hp.probeMaxBps > 0 && hp.startupCapBps > hp.probeMaxBps {
			hp.startupCapBps = hp.probeMaxBps
		}
	}
	hp.overloadStreak = 0
	hp.recoverStreak = 0
	hp.probingUp = false
	hp.plateauStreak = 0
	hp.kneeStreak = 0
	hp.cleanLossStreak = 0
	hp.cruiseUntil = time.Time{}
	hp.fecHoldUntil = time.Time{}
	hp.lastCleanLossAt = time.Time{}
	hp.lastProbeAt = time.Time{}
	hp.knownWireCapBps = 0
	hp.congested = false
	hp.rttBloatStreak = 0
	hp.rttCleanStreak = 0
	hp.backoffUntil = time.Time{}
	hp.backoffSRTTMs = 0
	hp.peakDelivWireBps = 0
	hp.peakDelivAt = time.Time{}
	hp.prevNetSRTTMs = 0
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.capConfirmCount = 0
	hp.prevProbeDelivBps = 0
	hp.retransEWMA = 0
	hp.fecProbeActive = false
	hp.fecProbeWindows = 0
	hp.fecProbeBadWindows = 0
	hp.fecPolicerCapPct = 0
	hp.fecPolicerCapUntil = time.Time{}
	hp.policerCapActive = false
	p.updateWireBpsLocked(hp)
	if hp.tokens < -hp.wireBps*0.050 {
		hp.tokens = -hp.wireBps * 0.050
	}
	p.syncKCPBucketLocked(hp, true)
	hp.mu.Unlock()
}

// SetHostMaxTargetMbps updates the negotiated auto_tune upper probe ceiling for all
// sessions belonging to addr's remote IP.
func (p *PacedPacketConn) SetHostMaxTargetMbps(addr net.Addr, maxMbps int) {
	if maxMbps <= 0 {
		return
	}
	newMaxBps := float64(maxMbps) * 1_000_000.0 / 8.0
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()

	hp.mu.Lock()
	hp.probeMaxBps = newMaxBps
	hp.explicitMax = true
	reduced := false
	if hp.ceilingTargetBps > hp.probeMaxBps {
		hp.ceilingTargetBps = hp.probeMaxBps
		reduced = true
	}
	if hp.effectiveTargetBps > hp.probeMaxBps {
		hp.effectiveTargetBps = hp.probeMaxBps
		reduced = true
	}
	if hp.startupCapBps > hp.probeMaxBps {
		hp.startupCapBps = hp.probeMaxBps
		reduced = true
	}
	if hp.knownWireCapBps > hp.probeMaxBps {
		hp.knownWireCapBps = hp.probeMaxBps
		reduced = true
	}
	p.updateWireBpsLocked(hp)
	if maxBurst := p.hostBurstForLocked(hp, hp.wireBps); hp.tokens > maxBurst {
		hp.tokens = maxBurst
	}
	if reduced {
		p.syncKCPBucketLocked(hp, true)
	}
	hp.mu.Unlock()
}

// KCPBucket returns the shared application-layer ratelimit.Bucket for all KCP sessions
// belonging to addr's remote IP so striped sessions share the target aggregate rate.
func (p *PacedPacketConn) KCPBucket(addr net.Addr) *ratelimit.Bucket {
	hk := hostKey(addr)
	p.peersMu.RLock()
	hp := p.hosts[hk]
	p.peersMu.RUnlock()
	if hp != nil {
		hp.mu.Lock()
		b := hp.kcpBucket
		hp.mu.Unlock()
		return b
	}
	p.peersMu.Lock()
	hp = p.getHostLocked(addr, time.Now())
	p.peersMu.Unlock()
	hp.mu.Lock()
	b := hp.kcpBucket
	hp.mu.Unlock()
	return b
}

func (p *PacedPacketConn) getPeer(addr net.Addr) *peerSession {
	key := ""
	if addr != nil {
		key = addr.String()
	}
	p.peersMu.RLock()
	ps := p.peers[key]
	p.peersMu.RUnlock()
	if ps != nil {
		return ps
	}
	now := time.Now()
	p.peersMu.Lock()
	if existing, ok := p.peers[key]; ok {
		p.peersMu.Unlock()
		return existing
	}
	hp := p.getHostLocked(addr, now)
	ps = &peerSession{host: hp}
	ps.lastActiveNs.Store(now.UnixNano())
	p.peers[key] = ps
	p.peersMu.Unlock()
	return ps
}

func (p *PacedPacketConn) burstFor(wireBps float64) float64 {
	// Target ~4ms of wire rate (min 48 KiB by default, capped at max(2*minBurst, 5ms wire rate)
	// <= 1 MiB) so 1-vCPU timer oversleep never discards refilled tokens at 500-2000M.
	b := wireBps * 0.004
	if b < p.minBurst {
		b = p.minBurst
	}
	maxCap := p.minBurst * 2
	if wireCap := wireBps * 0.005; wireCap > maxCap {
		maxCap = wireCap
	}
	if maxCap > 1024*1024 {
		maxCap = 1024 * 1024
	}
	if b > maxCap {
		b = maxCap
	}
	return b
}

// hostBurstForLocked tightens the token-bucket burst on clean, non-congested links
// (16-24 KiB, ~0.5ms of wire rate) to mimic kernel qdisc fq pacing and avoid micro-burst
// drops on shallow-queue optimized routes, while preserving full burstFor on lossy links.
func (p *PacedPacketConn) hostBurstForLocked(hp *hostPacer, wireBps float64) float64 {
	base := p.burstFor(wireBps)
	if hp == nil {
		return base
	}
	clean := !hp.congested &&
		hp.lossEWMA < 0.03 &&
		(!hp.peerRawLossValid || hp.peerRawLoss < 0.03) &&
		(!hp.rxLossHasSample.Load() || hp.rxRawLossEWMA < 0.03)
	if !clean {
		return base
	}
	cleanCap := wireBps * 0.0005 // ~0.5ms of wire rate
	if cleanCap < 16*1024 {
		cleanCap = 16 * 1024
	}
	if cleanCap > 24*1024 {
		cleanCap = 24 * 1024
	}
	if base > cleanCap {
		return cleanCap
	}
	return base
}

// inspectOutgoing classifies a KCP/FEC packet:
//   - isACKOnly: small pure ACK/window-probe frame that should bypass pacing
//   - isPush:    KCP data segment with sequence number sn
//   - isParity:  FEC parity shard in block groupIdx with 0-based index parityIdx and tier geometry (ds, ps)
func (p *PacedPacketConn) inspectOutgoing(pkt []byte) (isACKOnly bool, isPush bool, sn uint32, isParity bool, groupIdx uint32, parityIdx int, ds int, ps int) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		fecType := fecRaw & 0x00ff
		tier := uint8(fecRaw >> 8)
		if fecType == fecTypeTailParity || fecType == fecTypeHARQParity || fecType == fecTypeHARQTailParity {
			return false, false, 0, false, 0, -1, 0, 0
		}
		if fecType == fecTypeParity {
			seqid := binary.LittleEndian.Uint32(pkt[0:4])
			d, pr := p.fecShardsForTier(tier)
			ss := d + pr
			pIdx := -1
			var gIdx uint32
			if ss > 0 {
				gIdx = seqid / uint32(ss)
				pIdx = int(seqid%uint32(ss)) - d
			}
			return false, false, 0, true, gIdx, pIdx, d, pr
		}
		if fecType == fecTypeData {
			off = fecHeaderLen + 2 // kcp-go FEC data packets prefix 2-byte length before KCP payload
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return len(pkt) < ackBypassMaxSz, false, 0, false, 0, -1, 0, 0
	}
	end := len(pkt)
	if off == fecHeaderLen+2 {
		if sz := int(binary.LittleEndian.Uint16(pkt[fecHeaderLen : fecHeaderLen+2])); sz >= 2 && off+sz-2 < end {
			end = off + sz - 2
		}
	}
	if sn, ok := firstKCPPushSN(pkt[off:end]); ok {
		return false, true, sn, false, 0, -1, 0, 0
	}
	// Pure ACK / WASK / WINS packet (single or coalesced): bypass pacing so ACKs stay instant.
	return true, false, 0, false, 0, -1, 0, 0
}

func (p *PacedPacketConn) paceWait(ps *peerSession, pktLen int, isPush bool, sn uint32) time.Duration {
	now := time.Now()
	var newCount, retransCount, pushCount int
	if isPush {
		pushCount = 1
		ps.snMu.Lock()
		if !ps.hasMaxSN {
			ps.hasMaxSN = true
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			newCount = 1
		} else if int32(sn-ps.maxSN) > 0 {
			ps.maxSN = sn
			ps.txMaxSN.Store(sn)
			newCount = 1
		} else {
			retransCount = 1
		}
		ps.snMu.Unlock()
	}
	return p.paceWaitBatch(ps, now, pktLen, 1, pushCount, newCount, retransCount)
}

func (p *PacedPacketConn) paceWaitBatch(ps *peerSession, now time.Time, totalBytes int, pacedPkts, pushCount, newCount, retransCount int) time.Duration {
	nowNs := now.UnixNano()
	ps.lastActiveNs.Store(nowNs)

	hp := ps.host
	hp.lastActiveNs.Store(nowNs)

	var fecChg fecChange
	var tuneChg autoTuneChange
	var sessBuf [8]*kcp.UDPSession
	var teleBuf [8]kcp.SessionTelemetry
	nSess := 0
	var winClosed bool
	var winNew, winRetrans, winWireBytes uint64
	var winStartFECPct int
	var elapsedWin time.Duration
	var curWireBps, curTxBps, curLossEWMA float64
	var curMinSRTT, avgSRTT, netSRTT, maxRTTVar, varPad int32
	var curAppliedWnd, curAppliedInt int
	var curHasWireCap, curInStartup bool
	isPush := pushCount > 0

	hp.mu.Lock()
	wireBytes := totalBytes + pacedPkts*wireOverheadForHost(hp.hostKey)
	if isPush {
		// If continuous traffic has been absent for >= fecIdleReset (default 12s) — including
		// periods with only smux keepalives or sparse pings — immediately restore full configured
		// FEC parity shards BEFORE classifying this burst so the first packets of a new request
		// always enjoy full Reed-Solomon protection.
		fecChg = p.resetIdleFECLocked(hp, now)
	}
	if newCount > 0 {
		hp.winNew += uint64(newCount)
	}
	if retransCount > 0 {
		hp.winRetrans += uint64(retransCount)
	}
	if wireBytes > 0 {
		hp.winWireBytes += uint64(wireBytes)
	}

	needSRTTSeed := isPush && !hp.srttSeeded.Load() && len(hp.sessions) > 0
	if isPush {
		total := hp.winNew + hp.winRetrans
		elapsedWin = now.Sub(hp.winStart)
		winDur := 250 * time.Millisecond
		if p.autoTune && hp.bbrStarted && hp.bbrState == bbrStartup {
			winDur = 140 * time.Millisecond
			if hp.minSRTTMs > 0 {
				winDur = time.Duration(hp.minSRTTMs*5/4)*time.Millisecond + 15*time.Millisecond
				if winDur < 60*time.Millisecond {
					winDur = 60 * time.Millisecond
				} else if winDur > 180*time.Millisecond {
					winDur = 180 * time.Millisecond
				}
			}
		}
		bootstrapReady := p.autoTune && !p.fixedInterval && !hp.intBootstrapped && elapsedWin >= 120*time.Millisecond && total >= 32
		if (elapsedWin >= winDur && total >= 16) || bootstrapReady {
			winClosed = true
			if bootstrapReady {
				hp.intBootstrapped = true
			}
			winNew = hp.winNew
			winRetrans = hp.winRetrans
			winWireBytes = hp.winWireBytes
			winStartFECPct = hp.winStartFECPct
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winWireBytes = 0
			hp.winStart = now
			hp.winStartFECPct = int(hp.activeFECPct.Load())
		} else if elapsedWin >= time.Second {
			// Traffic paused or sparse (<16 PUSH/s): never scale FEC down during idle;
			// reset scale-down timer and decay transient loss/overload backoff.
			hp.lossEWMA *= 0.5
			hp.retransEWMA *= 0.5
			hp.overloadStreak = 0
			hp.recoverStreak = 0
			hp.cleanLossStreak = 0
			hp.cleanBulkStreak = 0
			hp.plateauStreak = 0
			hp.kneeStreak = 0
			hp.rttBloatStreak = 0
			hp.rttCleanStreak = 0
			hp.congested = false
			hp.drainUntil = time.Time{}
			hp.drainGain = 1.0
			hp.probingUp = false
			hp.fecProbeActive = false
			hp.fecProbeWindows = 0
			hp.fecProbeBadWindows = 0
			if !hp.fecPolicerCapUntil.IsZero() && !now.Before(hp.fecPolicerCapUntil) {
				hp.fecPolicerCapUntil = time.Time{}
				hp.fecPolicerCapPct = 0
				hp.policerCapActive = false
			}
			hp.lastProbeAt = time.Time{}
			hp.fecDownSince = time.Time{}
			hp.fecWarmupDone = false
			if !hp.lastFlowAt.IsZero() && now.Sub(hp.lastFlowAt) >= 30*time.Second {
				hp.knownWireCapBps = 0
				hp.capConfirmCount = 0
				hp.prevProbeDelivBps = 0
				hp.peakDelivWireBps = 0
				hp.peakDelivAt = time.Time{}
			}
			if hp.ceilingTargetBps > 0 {
				if p.autoTune && hp.hasCleanBaseline && hp.maxDeliveredBps > hp.ceilingTargetBps {
					learned := hp.maxDeliveredBps * 0.94
					if len(hp.sessions) > 0 {
						learned *= p.frameOverheadFactor(hp.hostKey) * p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
					}
					if learned < hp.ceilingTargetBps {
						learned = hp.ceilingTargetBps
					}
					if hp.probeMaxBps > 0 && learned > hp.probeMaxBps {
						learned = hp.probeMaxBps
					}
					if hp.knownWireCapBps > 0 && learned > hp.knownWireCapBps {
						learned = hp.knownWireCapBps
					}
					if hp.effectiveTargetBps != learned {
						hp.effectiveTargetBps = learned
						p.syncKCPBucketLocked(hp, false)
					}
				} else if hp.effectiveTargetBps < hp.ceilingTargetBps && (hp.knownWireCapBps == 0 || hp.effectiveTargetBps < hp.knownWireCapBps) {
					nextEff := hp.ceilingTargetBps
					if hp.knownWireCapBps > 0 && nextEff > hp.knownWireCapBps {
						nextEff = hp.knownWireCapBps
					}
					if hp.explicitMax && hp.probeMaxBps > 0 && nextEff > hp.probeMaxBps {
						nextEff = hp.probeMaxBps
					}
					hp.effectiveTargetBps = nextEff
					p.syncKCPBucketLocked(hp, false)
				}
				if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > hp.probeMaxBps {
					hp.effectiveTargetBps = hp.probeMaxBps
					p.syncKCPBucketLocked(hp, true)
				}
				p.updateWireBpsLocked(hp)
			}
			hp.winAckedSegs.Store(0)
			hp.winNew = 0
			hp.winRetrans = 0
			hp.winWireBytes = 0
			hp.winStart = now
		}
	}

	if winClosed || needSRTTSeed {
		for s := range hp.sessions {
			sessBuf[nSess] = s
			nSess++
			if nSess == len(sessBuf) {
				break
			}
		}
	}

	if winClosed || (needSRTTSeed && nSess > 0) {
		hp.mu.Unlock()
		// Sample KCP session telemetry without holding hp.mu (strict lock ordering).
		var sumSRTT, cntSRTT int64
		for i := 0; i < nSess; i++ {
			tm := sessBuf[i].GetTelemetry()
			teleBuf[i] = tm
			if tm.SRTTMs > 0 {
				sumSRTT += int64(tm.SRTTMs)
				cntSRTT++
				if tm.RTTVarMs > maxRTTVar {
					maxRTTVar = tm.RTTVarMs
				}
			}
		}
		if cntSRTT > 0 {
			avgSRTT = int32(sumSRTT / cntSRTT)
		}
		hp.mu.Lock()

		if avgSRTT > 0 {
			hp.srttSeeded.Store(true)
			if needSRTTSeed && !winClosed && hp.minSRTTMs == 0 {
				hp.minSRTTMs = avgSRTT
				hp.lastSRTTMs = avgSRTT
				hp.lastRTTVarMs = maxRTTVar
				hp.minSRTTAt = now
			}
		}
	}

	if winClosed {
		total := winNew + winRetrans
		elapsedSec := elapsedWin.Seconds()
		if elapsedSec > 0 {
			curTxBps = float64(total) * p.segPayloadB / elapsedSec
		}
		hasSessTelemetry := nSess > 0
		var deltaAckedBytes, deltaAckedSegs, deltaLost, deltaFast, deltaEarly, totalSenderQ uint64
		var maxQueueWaitMs int32
		for i := 0; i < nSess; i++ {
			s := sessBuf[i]
			if _, still := hp.sessions[s]; !still {
				continue
			}
			cur := teleBuf[i]
			if cur.SenderQueueLen > 0 {
				totalSenderQ += uint64(cur.SenderQueueLen)
			}
			if cur.QueueWaitMs > maxQueueWaitMs {
				maxQueueWaitMs = cur.QueueWaitMs
			}
			if prev, ok := hp.sessTelemetry[s]; ok {
				if cur.AckedBytes >= prev.AckedBytes {
					deltaAckedBytes += cur.AckedBytes - prev.AckedBytes
				}
				if cur.AckedSegs >= prev.AckedSegs {
					deltaAckedSegs += cur.AckedSegs - prev.AckedSegs
				}
				if cur.LostSegs >= prev.LostSegs {
					deltaLost += cur.LostSegs - prev.LostSegs
				}
				if cur.FastRetransSegs >= prev.FastRetransSegs {
					deltaFast += cur.FastRetransSegs - prev.FastRetransSegs
				}
				if cur.EarlyRetransSegs >= prev.EarlyRetransSegs {
					deltaEarly += cur.EarlyRetransSegs - prev.EarlyRetransSegs
				}
			} else {
				deltaAckedBytes += cur.AckedBytes
				deltaAckedSegs += cur.AckedSegs
				deltaLost += cur.LostSegs
				deltaFast += cur.FastRetransSegs
				deltaEarly += cur.EarlyRetransSegs
			}
			hp.sessTelemetry[s] = cur
		}

		var localQueueMs int32
		rateRef := hp.wireBps
		if totalSenderQ > 0 && rateRef > 0 {
			pktWireB := p.segPayloadB + float64(kcpMinHeader) + float64(wireOverheadForHost(hp.hostKey))
			if p.fecEnabled {
				pktWireB += 8
			}
			pktWireB *= p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
			localQueueMs = int32((float64(totalSenderQ) * pktWireB / rateRef) * 1000.0)
		}
		if maxQueueWaitMs > localQueueMs {
			localQueueMs = maxQueueWaitMs
		}
		netSRTT = avgSRTT - localQueueMs
		if avgSRTT > 0 {
			floorSRTT := hp.minSRTTMs
			if floorSRTT > 0 && avgSRTT < floorSRTT {
				floorSRTT = avgSRTT
			}
			if floorSRTT > 0 && netSRTT < floorSRTT {
				netSRTT = floorSRTT
			} else if netSRTT < 1 {
				netSRTT = 1
			}
		}

		prevMinSRTT := hp.minSRTTMs
		srttInflated := false
		srttSevere := false
		if avgSRTT > 0 {
			if prevMinSRTT > 0 && avgSRTT < prevMinSRTT {
				prevMinSRTT = avgSRTT
			}
			if prevMinSRTT > 0 && netSRTT < prevMinSRTT {
				netSRTT = prevMinSRTT
			}
			varPad = 0
			if maxRTTVar > 0 {
				if hp.lossEWMA >= 0.15 || (hp.peerRawLossValid && hp.peerRawLoss >= 0.10) {
					varPad = maxRTTVar
					if varPad > 45 {
						varPad = 45
					}
				} else if maxRTTVar > 20 {
					// Real WAN routing jitter on low-loss links can spike rttvar > 20ms
					// without actual queue buildup (steady netem links stay < 5ms).
					varPad = maxRTTVar / 3
					if varPad > 30 {
						varPad = 30
					}
				}
			}
			srttInflated = prevMinSRTT > 0 && netSRTT > (prevMinSRTT*125)/100+15+varPad
			srttSevere = prevMinSRTT > 0 && netSRTT > (prevMinSRTT*150)/100+35+varPad
			// Detect sustained unloaded base-RTT route shift (e.g. 95ms -> 140ms) and rebase
			// instead of staying deadlocked as srttInflated for 180s.
			if srttInflated && hp.bbrState != bbrDrain {
				if hp.srttElevatedSince.IsZero() {
					hp.srttElevatedSince = now
					hp.srttElevatedMinMs = netSRTT
				} else if netSRTT < hp.srttElevatedMinMs {
					hp.srttElevatedMinMs = netSRTT
				}
				if now.Sub(hp.srttElevatedSince) >= 12*time.Second &&
					hp.srttElevatedMinMs > hp.minSRTTMs &&
					(hp.wireBps <= hp.effectiveTargetBps*1.05 || maxRTTVar < 25) {
					hp.minSRTTMs = hp.srttElevatedMinMs
					hp.minSRTTAt = now
					hp.srttElevatedSince = time.Time{}
					hp.srttElevatedMinMs = 0
					srttInflated = false
					srttSevere = false
				}
			} else {
				hp.srttElevatedSince = time.Time{}
				hp.srttElevatedMinMs = 0
			}
			hp.lastSRTTMs = netSRTT
			hp.lastRTTVarMs = maxRTTVar
			if hp.minSRTTMs == 0 || avgSRTT < hp.minSRTTMs ||
				(!srttInflated && now.Sub(hp.minSRTTAt) >= 60*time.Second) ||
				now.Sub(hp.minSRTTAt) >= 180*time.Second {
				if avgSRTT < hp.minSRTTMs || hp.minSRTTMs == 0 {
					hp.minSRTTMs = avgSRTT
				} else {
					hp.minSRTTMs = netSRTT
				}
				hp.minSRTTAt = now
			}
		}

		wasInDrain := hp.bbrState == bbrDrain
		inDrain := !hp.drainUntil.IsZero() && now.Before(hp.drainUntil)
		drainElapsed := now.Sub(hp.drainStartAt)
		if !hp.drainUntil.IsZero() {
			earlyClean := drainElapsed >= 150*time.Millisecond && hp.minSRTTMs > 0 && netSRTT > 0 && netSRTT <= (hp.minSRTTMs*112)/100+8 && (avgSRTT <= 0 || avgSRTT <= (hp.minSRTTMs*115)/100+10)
			timedOut := !inDrain && (!wasInDrain || !srttInflated || drainElapsed >= 3*time.Second)
			if earlyClean || timedOut {
				hp.drainUntil = time.Time{}
				hp.drainGain = 1.0
				hp.congested = false
				inDrain = false
				p.updateWireBpsLocked(hp)
			}
		}

		retransLoss := float64(winRetrans) / float64(total)
		hp.retransEWMA = 0.7*hp.retransEWMA + 0.3*retransLoss
		overloadSampleLoss := retransLoss

		var deliveredBps float64
		ackedSegs := hp.winAckedSegs.Swap(0)
		if hasSessTelemetry && deltaAckedBytes > 0 && elapsedSec > 0 {
			deliveredBps = float64(deltaAckedBytes) / elapsedSec
			if deltaAckedSegs > ackedSegs {
				ackedSegs = deltaAckedSegs
			}
		} else if ackedSegs > 0 && elapsedSec > 0 {
			deliveredBps = float64(ackedSegs) * p.segPayloadB / elapsedSec
		}
		if deliveredBps > 0 {
			if hp.deliveryEWMA == 0 {
				hp.deliveryEWMA = deliveredBps
			} else {
				hp.deliveryEWMA = 0.65*hp.deliveryEWMA + 0.35*deliveredBps
			}
			// Delivery-backed sanity check for overload self-protection:
			// If ACKed forward progress is healthy despite KCP duplicate retransmits,
			// prevent false overload backoff while keeping full Brutal loss compensation.
			if ackedSegs >= winNew/2 && total > 0 {
				delivRatio := float64(ackedSegs) / float64(total)
				if delivRatio > 1.0 {
					delivRatio = 1.0
				}
				if delivLoss := 1.0 - delivRatio; delivLoss < overloadSampleLoss {
					overloadSampleLoss = 0.6*delivLoss + 0.4*retransLoss
				}
			}
		}

		frameFac := p.frameOverheadFactor(hp.hostKey)
		fecFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
		winFECFac := fecFac
		if hp.bbrStarted && winStartFECPct >= 0 {
			if wf := p.fecFactorForHost(hp, winStartFECPct); wf < winFECFac {
				// Blend start/end FEC factors when parity steps up mid-window.
				winFECFac = 0.5 * (wf + winFECFac)
			}
		}
		var curSentWireBps, ewmaDelivWireBps, estBottleWireBps float64
		if elapsedSec > 0 {
			curSentWireBps = float64(winWireBytes) / elapsedSec
		}
		if hasSessTelemetry {
			ewmaDelivWireBps = hp.deliveryEWMA * frameFac * winFECFac
			if hp.bbrStarted {
				nonRTOLoss := 0.0
				if !srttInflated && total > 0 {
					nonRTOLoss = float64(deltaFast+deltaEarly) / float64(total)
					if nonRTOLoss > 0.15 {
						nonRTOLoss = 0.15
					}
				}
				estBottleWireBps = deliveredBps * frameFac * winFECFac / (1.0 - nonRTOLoss)
			} else {
				nonRTOLoss := 0.0
				if total > 0 {
					nonRTOLoss = float64(deltaFast+deltaEarly) / float64(total)
					if nonRTOLoss > 0.35 {
						nonRTOLoss = 0.35
					}
				}
				estBottleWireBps = deliveredBps * frameFac * fecFac / (1.0 - nonRTOLoss)
			}
			if curSentWireBps > 0 && estBottleWireBps > curSentWireBps*1.10 {
				estBottleWireBps = curSentWireBps * 1.10
			}
			if hp.prevNetSRTTMs > 0 && netSRTT > hp.prevNetSRTTMs+5 && elapsedSec > 0 && curSentWireBps > 0 {
				qCap := curSentWireBps * elapsedSec / (elapsedSec + float64(netSRTT-hp.prevNetSRTTMs)/1000.0)
				if qCap > 0 && estBottleWireBps > qCap {
					estBottleWireBps = qCap
				}
			}
		} else {
			ewmaDelivWireBps = hp.deliveryEWMA
			estBottleWireBps = deliveredBps
		}
		if estBottleWireBps > 0 {
			if estBottleWireBps > hp.peakDelivWireBps {
				hp.peakDelivWireBps = estBottleWireBps
				hp.peakDelivAt = now
			} else if !hp.peakDelivAt.IsZero() && now.Sub(hp.peakDelivAt) > 10*time.Second {
				hp.peakDelivWireBps = 0.85*hp.peakDelivWireBps + 0.15*estBottleWireBps
			} else if elapsedWin <= time.Second {
				hp.peakDelivWireBps *= 0.992
			}
		}

		kcpRetransTotal := deltaLost + deltaFast + deltaEarly
		rtoDominated := hasSessTelemetry && kcpRetransTotal >= 8 && float64(deltaLost)/float64(kcpRetransTotal) >= 0.70
		isQueueCongested := srttInflated || (rtoDominated && hp.deliveryEWMA > 0 && curSentWireBps > ewmaDelivWireBps*1.25)

		sampleLoss := retransLoss
		if hasSessTelemetry && isQueueCongested {
			sampleLoss = float64(deltaFast+deltaEarly) / float64(total)
		}

		if isQueueCongested {
			hp.rttBloatStreak++
			hp.rttCleanStreak = 0
			if !p.autoTune {
				hp.congested = true
			}
		} else if !srttInflated && !inDrain && (hp.minSRTTMs == 0 || hp.lastSRTTMs <= (hp.minSRTTMs*115)/100+10) {
			hp.rttBloatStreak = 0
			hp.rttCleanStreak++
			if hp.rttCleanStreak >= 2 {
				hp.congested = false
			}
		} else {
			hp.rttBloatStreak = 0
		}

		admitRef := hp.kcpBucketBps
		if admitRef <= 0 {
			admitRef = hp.effectiveTargetBps
		}
		expectedWinSegs := 0.0
		if admitRef > 0 && p.segPayloadB > 0 {
			expectedWinSegs = (admitRef * elapsedSec) / p.segPayloadB
		}
		// Ignore pure post-EOF tail-drain windows (winNew == 0) on clean high-rate flows, and
		// classify bulk vs app-limited drain windows so partial EOF bursts never trigger
		// false 30% FEC snap-backs or policer-knee rate drops.
		isPureEOFDrain := p.autoTune && hp.hasCleanBaseline && expectedWinSegs >= 128 && winNew == 0
		isBulkWindow := expectedWinSegs < 128 || float64(winNew) >= expectedWinSegs*0.25
		if !isPureEOFDrain {
			if (!p.autoTune || !hp.hasCleanBaseline || isBulkWindow || sampleLoss < 0.01) &&
				(!isQueueCongested || sampleLoss > hp.lossEWMA) {
				hp.lossEWMA = 0.7*hp.lossEWMA + 0.3*sampleLoss
			}

			// Adaptive FEC parity pruning: ONLY allow scaling down when traffic is continuous
			// (window completed within <= 1s, i.e. >=16 PUSH pkt/s) and queue is uncongested.
			continuousFlow := elapsedWin <= time.Second
			allowScaleDown := continuousFlow && !srttInflated && !hp.congested && !isQueueCongested && !inDrain
			if continuousFlow {
				hp.lastFlowAt = now
				hp.lastFlowNs.Store(nowNs)
			}

			if p.autoTune && deliveredBps > 0 {
				sampleDeliv := deliveredBps
				maxAllowedDeliv := hp.wireBps * 1.05
				if hasSessTelemetry && frameFac*fecFac > 0 {
					maxAllowedDeliv = (hp.wireBps * 1.05) / (frameFac * fecFac)
				}
				if hp.wireBps > 0 && sampleDeliv > maxAllowedDeliv {
					sampleDeliv = maxAllowedDeliv
				}
				if sampleLoss < 0.03 {
					if sampleDeliv > hp.maxDeliveredBps {
						hp.maxDeliveredBps = sampleDeliv
					} else if continuousFlow && hp.maxDeliveredBps > sampleDeliv {
						hp.maxDeliveredBps *= 0.995
						if hp.maxDeliveredBps < sampleDeliv {
							hp.maxDeliveredBps = sampleDeliv
						}
					}
				}
			}

			floorBps := overloadFloorMbps * 1_000_000.0 / 8.0
			if hp.ceilingTargetBps > 0 && hp.ceilingTargetBps < floorBps {
				floorBps = hp.ceilingTargetBps
			}

			if hp.peerRawLossValid && hp.peerSteadyInit {
				dExp := hp.peerRawExp - hp.peerSteadyExp
				dLost := hp.peerRawLost - hp.peerSteadyLost
				if dExp >= 1_000_000 {
					// Unsigned wrap indicates peer counter reset; rebase cleanly.
					hp.peerSteadyExp = hp.peerRawExp
					hp.peerSteadyLost = hp.peerRawLost
					hp.peerSteadyHasSample = false
					hp.peerSteadyLoss = 0
				} else if dExp >= 64 {
					if dLost > dExp {
						dLost = dExp
					}
					winObsLoss := float64(dLost) / float64(dExp)
					if !hp.peerSteadyHasSample {
						hp.peerSteadyLoss = winObsLoss
						hp.peerSteadyHasSample = true
					} else {
						pVar := hp.peerSteadyLoss
						if pVar < 0.015 {
							pVar = 0.015
						}
						sigma := math.Sqrt(pVar * (1.0 - pVar) / float64(dExp))
						if math.Abs(winObsLoss-hp.peerSteadyLoss) > 3.0*sigma {
							hp.peerSteadyLoss = winObsLoss
						} else {
							hp.peerSteadyLoss = 0.75*hp.peerSteadyLoss + 0.25*winObsLoss
						}
					}
					hp.peerSteadyExp = hp.peerRawExp
					hp.peerSteadyLost = hp.peerRawLost
				}
			}

			policerRolledBack := false
			savedWinNew := hp.winNew
			hp.winNew = winNew
			if rbFEC, rbTune := p.verifyFECProbeLocked(hp, now, sampleLoss, deliveredBps, curTxBps, isBulkWindow, floorBps, hasSessTelemetry); rbFEC.oldPct != rbFEC.newPct || rbTune.reason != "" {
				policerRolledBack = true
				if rbFEC.oldPct != rbFEC.newPct {
					fecChg = rbFEC
				}
				if rbTune.reason != "" {
					tuneChg = rbTune
				}
			} else {
				preWireBps := hp.wireBps
				if chg := p.updateAutoFECLocked(hp, now, sampleLoss, allowScaleDown, srttInflated, isBulkWindow); chg.oldPct != chg.newPct {
					fecChg = chg
					if chg.newPct > chg.oldPct && chg.reason == "loss" {
						p.armFECProbeLocked(hp, now, chg.oldPct, preWireBps, sampleLoss, deliveredBps)
					}
				}
			}
			hp.winNew = savedWinNew

			// Hybrid BBR/Brutal auto-tuning & overload self-protection:
			if hp.ceilingTargetBps > 0 && !policerRolledBack {
				probeMax := hp.probeMaxBps
				if probeMax <= 0 {
					probeMax = hp.ceilingTargetBps
				}
				maxDeliveredWireBps := hp.maxDeliveredBps
				if hasSessTelemetry {
					maxDeliveredWireBps = hp.maxDeliveredBps * frameFac * fecFac
				}
				queueBackedOff := false
				cleanCond := !inDrain && continuousFlow && deliveredBps > 0 && sampleLoss < 0.005 && hp.lossEWMA < 0.006 && !srttInflated

				if p.autoTune && hasSessTelemetry && hp.bbrStarted {
					// Record physical loss sample into pacing-gain phase bucket (phaseFate).
					var obsSamples, obsLost uint64
					if hp.peerRawLossValid && hp.peerWinInit {
						dExp := hp.peerRawExp - hp.peerWinExp
						dLost := hp.peerRawLost - hp.peerWinLost
						if dExp >= 16 && dExp < 1_000_000 {
							if dLost > dExp {
								dLost = dExp
							}
							obsSamples = uint64(dExp)
							obsLost = uint64(dLost)
							hp.peerWinExp = hp.peerRawExp
							hp.peerWinLost = hp.peerRawLost
						}
					}
					if obsSamples == 0 && !hp.peerRawLossValid && !isQueueCongested {
						obsSamples = total
						obsLost = winRetrans
					}
					var curPhase pacePhase = phaseCruise
					switch {
					case wasInDrain || inDrain || hp.probeSubState == probeDown:
						curPhase = phaseDown
					case hp.bbrState == bbrStartup || hp.probeSubState == probeUp || hp.probingUp:
						curPhase = phaseUp
					}
					if obsSamples > 0 {
						hp.fate.Record(curPhase, obsSamples, obsLost, now)
					}
					hp.randomLossEst, hp.randomLossProven = hp.fate.RandomLoss(now)
					if !hp.randomLossProven && hp.bbrState == bbrStartup && hp.peerRawLossValid && !srttInflated && !hp.congested {
						hp.randomLossEst = hp.peerRawLoss
					}
					estBottleSendBps := estBottleWireBps
					if curSentWireBps > 0 && estBottleSendBps > curSentWireBps*1.05 {
						estBottleSendBps = curSentWireBps * 1.05
					}

					enterDrain := func(reason string, bottle float64) {
						queueBackedOff = true
						fromStartup := hp.bbrState == bbrStartup
						hp.bbrState = bbrDrain
						hp.probeSubState = probeCruise
						hp.probeAcceptStreak = 0
						hp.startupCapBps = 0
						hp.startupFullRounds = 0
						hp.startupOverrunRounds = 0
						validBottle := bottle >= floorBps
						if !validBottle {
							if hp.peakDelivWireBps >= floorBps {
								bottle = hp.peakDelivWireBps
								validBottle = true
							} else if hp.startupBestDeliv >= floorBps {
								bottle = hp.startupBestDeliv
								validBottle = true
							} else {
								// No delivery sample >= floorBps yet (e.g. idle/handshake jitter spike):
								// never collapse a high-capacity host down to floorBps or pin knownWireCapBps.
								bottle = hp.effectiveTargetBps * 0.85
							}
						}
						if validBottle && hp.peakDelivWireBps >= floorBps && bottle < hp.peakDelivWireBps*0.70 {
							bottle = hp.peakDelivWireBps * 0.90
						}
						// During cold startup, never let a single low early delivery sample
						// (loss < 5%) collapse a high-capacity host 20x down to ~10-35 Mbps in one step.
						if fromStartup && sampleLoss < 0.05 && hp.effectiveTargetBps > floorBps {
							if startFloor := hp.effectiveTargetBps * 0.25; bottle < startFloor {
								bottle = startFloor
							}
						}
						pinCap := validBottle && !(fromStartup && hp.ceilingTargetBps > 0 && bottle < hp.ceilingTargetBps*0.25)
						if pinCap {
							if hp.knownWireCapBps > 0 && bottle >= hp.knownWireCapBps*0.85 && bottle <= hp.knownWireCapBps*1.15 {
								if hp.capConfirmCount < 4 {
									hp.capConfirmCount++
								}
							} else if hp.capConfirmCount == 0 {
								hp.capConfirmCount = 1
							}
						} else if fromStartup && validBottle {
							hp.capConfirmCount = 0
						}
						newTarget := bottle * 0.98
						if newTarget < floorBps {
							newTarget = floorBps
						}
						if newTarget > probeMax {
							newTarget = probeMax
						}
						oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
						newMbps := newTarget * 8.0 / 1_000_000.0
						hp.effectiveTargetBps = newTarget
						if pinCap {
							capBase := bottle
							if capBase < floorBps {
								capBase = floorBps
							}
							if capBase > probeMax {
								capBase = probeMax
							}
							hp.knownWireCapBps = capBase
						} else if fromStartup && validBottle {
							hp.knownWireCapBps = 0
						}
						excessMs := netSRTT - hp.minSRTTMs
						if excessMs < 30 {
							excessMs = 30
						}
						var drainDur time.Duration
						switch {
						case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3:
							hp.drainGain = 0.25
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 300*time.Millisecond
							if drainDur < 500*time.Millisecond {
								drainDur = 500 * time.Millisecond
							}
							if drainDur > 2500*time.Millisecond {
								drainDur = 2500 * time.Millisecond
							}
						case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*2:
							hp.drainGain = 0.50
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 200*time.Millisecond
							if drainDur < 400*time.Millisecond {
								drainDur = 400 * time.Millisecond
							}
							if drainDur > 2000*time.Millisecond {
								drainDur = 2000 * time.Millisecond
							}
						default:
							hp.drainGain = 0.75
							drainDur = time.Duration(excessMs)*2*time.Millisecond + 150*time.Millisecond
							if drainDur < 300*time.Millisecond {
								drainDur = 300 * time.Millisecond
							}
							if drainDur > 1500*time.Millisecond {
								drainDur = 1500 * time.Millisecond
							}
						}
						if hp.minSRTTMs > 0 {
							if minDrain := time.Duration(hp.minSRTTMs) * 3 * time.Millisecond; drainDur < minDrain {
								drainDur = minDrain
							}
						}
						if drainDur < 350*time.Millisecond {
							drainDur = 350 * time.Millisecond
						}
						if drainDur > 2500*time.Millisecond {
							drainDur = 2500 * time.Millisecond
						}
						hp.drainStartAt = now
						hp.drainUntil = now.Add(drainDur)
						hp.congested = true
						hp.probingUp = false
						hp.plateauStreak = 0
						hp.kneeStreak = 0
						hp.rttBloatStreak = 0
						hp.fecProbeActive = false
						hp.fecProbeWindows = 0
						hp.fecProbeBadWindows = 0
						hp.backoffUntil = hp.drainUntil
						hp.backoffSRTTMs = netSRTT
						cruiseDur := drainDur + time.Duration(hp.capConfirmCount)*4*time.Second
						if fromStartup {
							cruiseDur = drainDur + 2500*time.Millisecond
							if cruiseDur < 3*time.Second {
								cruiseDur = 3 * time.Second
							}
							if cruiseDur > 5*time.Second {
								cruiseDur = 5 * time.Second
							}
						} else {
							if cruiseDur < 5*time.Second {
								cruiseDur = 5 * time.Second
							}
							if cruiseDur > 16*time.Second {
								cruiseDur = 16 * time.Second
							}
						}
						hp.cruiseUntil = now.Add(cruiseDur)
						hp.nextDownCheckAt = now.Add(10 * time.Second)
						fecHoldDur := drainDur + time.Second
						if fecHoldDur < 2*time.Second {
							fecHoldDur = 2 * time.Second
						}
						hp.fecHoldUntil = now.Add(fecHoldDur)
						if hp.tokens > 0 {
							hp.tokens = 0
						}
						p.updateWireBpsLocked(hp)
						p.syncKCPBucketLocked(hp, true)
						hp.lastLoggedTargetMbps = newMbps
						if reason != "queue-bloat" || newMbps < oldMbps-0.5 {
							tuneChg = autoTuneChange{
								oldMbps: oldMbps, newMbps: newMbps, reason: reason,
								srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
							}
						}
					}

					switch hp.bbrState {
					case bbrStartup:
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						resumeBloat := hp.resumeMinRTTMs > 0 && netSRTT > (hp.resumeMinRTTMs*125)/100+15
						lossyColdStartup := hp.peerRawLossValid && hp.peerRawLoss >= 0.10 && hp.startupCapBps <= 64.0*1_000_000.0/8.0
						srttTrigger := netSRTT > (hp.minSRTTMs*112)/100+8+varPad && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.10)
						if lossyColdStartup && hp.rttBloatStreak < 2 {
							srttTrigger = false
						}
						hasDelivForExit := estBottleWireBps >= floorBps || hp.startupBestDeliv >= floorBps || hp.peakDelivWireBps >= floorBps || (curSentWireBps >= hp.wireBps*0.25 && hp.rttBloatStreak >= 2)
						startupSaturated := curSentWireBps >= hp.wireBps*0.45 && (estBottleWireBps >= floorBps || hp.startupBestDeliv >= floorBps)
						hystartExit := hasDelivForExit && hp.minSRTTMs > 0 && isBulkWindow && continuousFlow &&
							((startupSaturated && (srttSevere || resumeBloat || srttTrigger)) ||
								(hp.rttBloatStreak >= 2 && (srttSevere || resumeBloat || srttTrigger)))
						var obsLossFrac float64
						if obsSamples > 0 {
							obsLossFrac = float64(obsLost) / float64(obsSamples)
						}
						overrunThresh := hp.randomLossEst + 0.15
						if overrunThresh < 0.25 {
							overrunThresh = 0.25
						}
						if isBulkWindow && obsSamples >= 16 && obsLossFrac > overrunThresh && hp.startupBestDeliv > 0 && estBottleWireBps <= hp.startupBestDeliv*1.10 {
							hp.startupOverrunRounds++
						} else {
							hp.startupOverrunRounds = 0
						}
						overrunExit := hp.startupOverrunRounds >= 2
						if estBottleWireBps > hp.startupBestDeliv*1.25 {
							hp.startupBestDeliv = estBottleWireBps
							hp.startupFullRounds = 0
						} else if estBottleWireBps > hp.startupBestDeliv {
							hp.startupBestDeliv = estBottleWireBps
							if isBulkWindow && curSentWireBps >= hp.wireBps*0.72 {
								hp.startupFullRounds++
							}
						} else if isBulkWindow && curSentWireBps >= hp.wireBps*0.72 && hp.startupBestDeliv > 0 {
							hp.startupFullRounds++
						}
						plateauExit := hp.startupFullRounds >= 3

						if hystartExit || overrunExit || plateauExit {
							bottle := estBottleWireBps
							if (!srttInflated || bottle < floorBps) && hp.peakDelivWireBps > bottle {
								bottle = hp.peakDelivWireBps
							}
							reason := "startup-exit"
							if hystartExit {
								reason = "queue-bloat"
							} else if overrunExit {
								reason = "policer-overrun"
								hp.policerCapActive = true
								hp.fecPolicerCapUntil = now.Add(15 * time.Second)
								hp.fecPolicerCapPct = int(hp.activeFECPct.Load())
								if hp.fecPolicerCapPct > 25 {
									hp.fecPolicerCapPct = 25
								}
							}
							enterDrain(reason, bottle)
						} else if isBulkWindow && hp.startupOverrunRounds == 0 && (curSentWireBps >= hp.wireBps*0.60 || deliveredBps > 0) {
							oldMbps := hp.startupCapBps * 8.0 / 1_000_000.0
							nextCap := hp.startupCapBps * 2.0
							if hp.startupFullRounds > 0 && estBottleWireBps > 0 && hp.startupCapBps > estBottleWireBps*1.5 && curSentWireBps > estBottleSendBps*1.15 {
								// Delivery stopped doubling (lag-free plateau): stop multiplying past bottleneck.
								nextCap = hp.startupCapBps
							} else if dCap := estBottleWireBps * 2.0; dCap > nextCap {
								nextCap = dCap
							}
							// Anchor Startup growth to <= 2.6x observed peak wire delivery (with 32 Mbps floor
							// and never shrinking below current startupCapBps) so shaped 20M-100M links never
							// overshoot to 250-512 Mbps while 1G links still double every RTT.
							delivRef := hp.startupBestDeliv
							if estBottleWireBps > delivRef {
								delivRef = estBottleWireBps
							}
							if delivRef > 0 {
								if hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+10 && hp.startupCapBps > delivRef*1.6 {
									// Queue is already forming and pacing is >= 1.6x delivery: hold flat instead of multiplying further.
									nextCap = hp.startupCapBps
								} else {
									mult := 2.2
									if hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+8 {
										mult = 1.75
									}
									capByDeliv := delivRef * mult
									if minFloor := 32.0 * 1_000_000.0 / 8.0; capByDeliv < minFloor {
										capByDeliv = minFloor
									}
									if capByDeliv < hp.startupCapBps {
										capByDeliv = hp.startupCapBps
									}
									if nextCap > capByDeliv {
										nextCap = capByDeliv
									}
								}
							}
							if nextCap > probeMax {
								nextCap = probeMax
							}
							if nextCap < floorBps {
								nextCap = floorBps
							}
							hp.startupCapBps = nextCap
							if nextCap > hp.effectiveTargetBps {
								hp.effectiveTargetBps = nextCap
							}
							newMbps := nextCap * 8.0 / 1_000_000.0
							if newMbps-oldMbps >= 50.0 || (nextCap >= probeMax*0.999 && oldMbps < newMbps-1.0) {
								hp.lastLoggedTargetMbps = newMbps
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "startup",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
						}

					case bbrDrain:
						drainElapsed := now.Sub(hp.drainStartAt)
						if srttInflated && drainElapsed < 3*time.Second {
							queueBackedOff = true
							switch {
							case hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*5)/2:
								hp.drainGain = 0.25
							case srttSevere || (hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+30):
								hp.drainGain = 0.50
							default:
								hp.drainGain = 0.75
							}
							hp.drainUntil = now.Add(400 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							if netSRTT > hp.backoffSRTTMs {
								hp.backoffSRTTMs = netSRTT
							}
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else if !inDrain && (!srttInflated || drainElapsed >= 3*time.Second) {
							hp.bbrState = bbrProbeBW
							hp.probeSubState = probeCruise
							hp.drainUntil = time.Time{}
							hp.drainGain = 1.0
							hp.congested = false
							p.updateWireBpsLocked(hp)
						}

					case bbrProbeBW:
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						srttFalling := hp.prevNetSRTTMs > 0 && netSRTT > 0 && netSRTT < hp.prevNetSRTTMs-10
						alreadyBelowBottle := curSentWireBps > 0 && estBottleWireBps > 0 && curSentWireBps <= estBottleWireBps*0.95
						canBackoff := !srttFalling && !alreadyBelowBottle
						hasLoadForBackoff := continuousFlow && (estBottleWireBps > 0 || curSentWireBps >= floorBps)
						if isBulkWindow && hasLoadForBackoff && canBackoff &&
							((srttSevere && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.12)) ||
								(hp.rttBloatStreak >= 2 && (estBottleWireBps == 0 || curSentWireBps > estBottleSendBps*1.04))) {
							bottle := estBottleWireBps
							if (!srttInflated || bottle < floorBps) && hp.peakDelivWireBps > bottle {
								bottle = hp.peakDelivWireBps
							}
							enterDrain("queue-bloat", bottle)
							break
						}

						switch hp.probeSubState {
						case probeCruise:
							if estBottleWireBps > 0 && isBulkWindow {
								if hp.probeCruiseDelivEWMA == 0 {
									hp.probeCruiseDelivEWMA = estBottleWireBps
								} else {
									hp.probeCruiseDelivEWMA = 0.70*hp.probeCruiseDelivEWMA + 0.30*estBottleWireBps
								}
							}
							if now.After(hp.cruiseUntil) && isBulkWindow && !srttInflated {
								if (hp.randomLossEst >= 0.02 || hp.peerRawLoss >= 0.02) && now.After(hp.nextDownCheckAt) {
									hp.probeSubState = probeDown
									hp.probeGain = 0.85
									hp.probeStartAt = now
								} else if hp.effectiveTargetBps < probeMax && (!hp.explicitMax || hp.effectiveTargetBps < probeMax*0.97) {
									hp.probeSubState = probeUp
									hp.probingUp = true
									hp.probeGain = 1.20
									if hp.knownWireCapBps > 0 {
										if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
											hp.probeGain = 1.25
										} else {
											hp.probeGain = 1.12
										}
									}
									if hp.explicitMax && hp.probeMaxBps > 0 && hp.effectiveTargetBps > 0 {
										if maxGain := hp.probeMaxBps / hp.effectiveTargetBps; hp.probeGain > maxGain {
											hp.probeGain = maxGain
										}
									}
									hp.probeStartAt = now
									hp.probeUpDelivSum = 0
									hp.probeUpDelivCnt = 0
									hp.fate.ResetProbe()
								}
							}

						case probeDown:
							downDur := 250 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > downDur {
									downDur = srttDur
								}
							}
							if downDur > 400*time.Millisecond {
								downDur = 400 * time.Millisecond
							}
							if now.Sub(hp.probeStartAt) >= downDur {
								hp.probeSubState = probeCruise
								hp.probeGain = 1.0
								hp.nextDownCheckAt = now.Add(12 * time.Second)
							}

						case probeUp:
							skipDur := 60 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * time.Millisecond; srttDur > skipDur {
									skipDur = srttDur
								}
							}
							if skipDur > 200*time.Millisecond {
								skipDur = 200 * time.Millisecond
							}
							if estBottleWireBps > 0 && isBulkWindow && now.Sub(hp.probeStartAt) >= skipDur {
								hp.probeUpDelivSum += estBottleWireBps
								hp.probeUpDelivCnt++
							}
							upDur := 350 * time.Millisecond
							if hp.lastSRTTMs > 0 {
								if srttDur := time.Duration(hp.lastSRTTMs) * 3 * time.Millisecond; srttDur > upDur {
									upDur = srttDur
								}
							}
							if upDur > 750*time.Millisecond {
								upDur = 750 * time.Millisecond
							}
							if srttInflated || now.Sub(hp.probeStartAt) >= upDur {
								avgUp := estBottleWireBps
								if hp.probeUpDelivCnt > 0 {
									avgUp = hp.probeUpDelivSum / float64(hp.probeUpDelivCnt)
								}
								accepted, isPolicer := hp.fate.JudgeProbe(hp.probeGain, avgUp, hp.probeCruiseDelivEWMA, srttInflated, now)
								hp.probingUp = false
								hp.probeSubState = probeCruise
								hp.probeGain = 1.0
								if accepted {
									oldEff := hp.effectiveTargetBps
									oldMbps := oldEff * 8.0 / 1_000_000.0
									if hp.knownWireCapBps > 0 && avgUp > hp.knownWireCapBps*1.04 {
										hp.knownWireCapBps = 0
									}
									nextEff := oldEff
									cruiseGap := 1500 * time.Millisecond
									if avgUp > 0 && oldEff > avgUp*1.4 {
										// Delivery lags far behind offered rate (e.g. app/window-limited or
										// shallow-queue route): stop multiplying target upward.
										hp.probeAcceptStreak = 0
										cruiseGap = 2500 * time.Millisecond
									} else {
										hp.probeAcceptStreak++
										grow := 1.12
										if hp.knownWireCapBps == 0 {
											if hp.probeAcceptStreak >= 3 {
												grow = 1.60
												cruiseGap = 750 * time.Millisecond
											} else if hp.probeAcceptStreak >= 2 {
												grow = 1.35
												cruiseGap = 750 * time.Millisecond
											}
										}
										nextEff = oldEff * grow
										if avgUp > nextEff {
											nextEff = avgUp
										}
										if avgUp > 0 {
											if capByDeliv := avgUp * 1.5; nextEff > capByDeliv {
												nextEff = capByDeliv
											}
										}
										if nextEff < oldEff {
											nextEff = oldEff
										}
										if nextEff > probeMax {
											nextEff = probeMax
										}
									}
									hp.effectiveTargetBps = nextEff
									hp.capConfirmCount = 0
									hp.policerCapActive = false
									hp.cruiseUntil = now.Add(cruiseGap)
									newMbps := nextEff * 8.0 / 1_000_000.0
									if nextEff > oldEff && (newMbps-oldMbps >= 20.0 || nextEff >= probeMax*0.999) {
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "probe-accept",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								} else {
									hp.probeAcceptStreak = 0
									if hp.capConfirmCount < 4 {
										hp.capConfirmCount++
									}
									holdSecs := 4 * (1 << uint(hp.capConfirmCount-1))
									if hp.ceilingTargetBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps*0.25 {
										if holdSecs > 8 {
											holdSecs = 8
										}
									} else if holdSecs > 28 {
										holdSecs = 28
									}
									cleanPlateau := !srttInflated && !isPolicer && sampleLoss < 0.02 && hp.lossEWMA < 0.02
									if cleanPlateau {
										// Clean non-congested probe plateau: hold current cruising target
										// (probeGain already reset to 1.0) without ratcheting down toward decayed peakDelivWireBps.
										hp.cruiseUntil = now.Add(time.Duration(holdSecs) * time.Second)
									} else {
										capBase := hp.probeCruiseDelivEWMA
										if hp.peakDelivWireBps > capBase {
											capBase = hp.peakDelivWireBps
										}
										if capBase <= 0 {
											capBase = avgUp
										}
										if capBase < floorBps {
											capBase = floorBps
										}
										if capBase > probeMax {
											capBase = probeMax
										}
										oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
										hp.knownWireCapBps = capBase
										hp.effectiveTargetBps = capBase * 0.98
										if hp.effectiveTargetBps < floorBps {
											hp.effectiveTargetBps = floorBps
										}
										hp.cruiseUntil = now.Add(time.Duration(holdSecs) * time.Second)
										if isPolicer {
											hp.policerCapActive = true
											hp.fecPolicerCapUntil = now.Add(15 * time.Second)
											hp.fecPolicerCapPct = int(hp.activeFECPct.Load())
											if hp.fecPolicerCapPct > 25 {
												hp.fecPolicerCapPct = 25
											}
										}
										if srttInflated {
											enterDrain("rtt-bloat", capBase)
										} else {
											newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
											reason := "plateau"
											if isPolicer {
												reason = "policer-knee"
											}
											hp.lastLoggedTargetMbps = newMbps
											tuneChg = autoTuneChange{
												oldMbps: oldMbps, newMbps: newMbps, reason: reason,
												srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
											}
										}
									}
								}
							}
						}
					}

					// Suppress legacy overload loop while BBR state machine owns this host.
					if !queueBackedOff {
						p.updateWireBpsLocked(hp)
					}
					queueBackedOff = true
				} else if p.autoTune {
					settleDur := 350 * time.Millisecond
					if hp.lastSRTTMs > 0 {
						if srttDur := time.Duration(hp.lastSRTTMs) * 2 * time.Millisecond; srttDur > settleDur {
							settleDur = srttDur
						}
					}
					if settleDur > 750*time.Millisecond {
						settleDur = 750 * time.Millisecond
					}

					srttFalling := hp.prevNetSRTTMs > 0 && netSRTT > 0 && netSRTT < hp.prevNetSRTTMs-10
					alreadyBelowBottle := curSentWireBps > 0 && estBottleWireBps > 0 && curSentWireBps <= estBottleWireBps*0.95
					canBackoff := (!inDrain || (hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+50)) && !srttFalling && !alreadyBelowBottle
					overConfiguredCold := hasSessTelemetry && hp.appliedWnd >= 512 && hp.lossEWMA < 0.15 && estBottleWireBps > 0 && curSentWireBps > estBottleWireBps*1.55 && hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs+60+varPad

					// BBR-style queue-bloat backoff: lock knownWireCapBps near peakDelivWireBps
					// and apply severity-scaled temporary Drain pacing gain without re-slashing during active Drain.
					if isBulkWindow && canBackoff &&
						((srttSevere && (estBottleWireBps == 0 || curSentWireBps > estBottleWireBps*1.12)) ||
							overConfiguredCold ||
							(hp.rttBloatStreak >= 2 && (estBottleWireBps == 0 || curSentWireBps > estBottleWireBps*1.02))) {
						queueBackedOff = true
						if inDrain && hp.backoffSRTTMs > 0 && netSRTT > hp.backoffSRTTMs+50 {
							hp.drainGain = 0.25
							hp.drainUntil = now.Add(1500 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else if srttSevere && !hp.backoffUntil.IsZero() && now.Sub(hp.backoffUntil) < 1500*time.Millisecond {
							if hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3 {
								hp.drainGain = 0.25
							} else {
								hp.drainGain = 0.50
							}
							hp.drainUntil = now.Add(800 * time.Millisecond)
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							hp.rttBloatStreak = 0
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
						} else {
							refWire := hp.peakDelivWireBps
							if estBottleWireBps > refWire {
								refWire = estBottleWireBps
							}
							if refWire <= 0 {
								refWire = hp.effectiveTargetBps * 0.85
							}
							if hp.knownWireCapBps > 0 && refWire >= hp.knownWireCapBps*0.85 && refWire <= hp.knownWireCapBps*1.15 {
								if hp.capConfirmCount < 3 {
									hp.capConfirmCount++
								}
							} else {
								hp.capConfirmCount = 1
							}
							newTarget := refWire * 0.98
							if newTarget >= hp.effectiveTargetBps*0.98 {
								newTarget = hp.effectiveTargetBps * 0.96
							}
							if newTarget < floorBps {
								newTarget = floorBps
							}
							oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
							newMbps := newTarget * 8.0 / 1_000_000.0
							hp.effectiveTargetBps = newTarget
							capBase := refWire * 1.00
							if capBase < floorBps {
								capBase = floorBps
							}
							hp.knownWireCapBps = capBase
							excessMs := netSRTT - hp.minSRTTMs
							if excessMs < 30 {
								excessMs = 30
							}
							var drainDur time.Duration
							switch {
							case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*3:
								hp.drainGain = 0.25
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 300*time.Millisecond
								if drainDur < 500*time.Millisecond {
									drainDur = 500 * time.Millisecond
								}
								if drainDur > 2500*time.Millisecond {
									drainDur = 2500 * time.Millisecond
								}
							case hp.minSRTTMs > 0 && netSRTT > hp.minSRTTMs*2:
								hp.drainGain = 0.50
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 200*time.Millisecond
								if drainDur < 400*time.Millisecond {
									drainDur = 400 * time.Millisecond
								}
								if drainDur > 2000*time.Millisecond {
									drainDur = 2000 * time.Millisecond
								}
							default:
								hp.drainGain = 0.75
								drainDur = time.Duration(excessMs)*2*time.Millisecond + 150*time.Millisecond
								if drainDur < 300*time.Millisecond {
									drainDur = 300 * time.Millisecond
								}
								if drainDur > 1500*time.Millisecond {
									drainDur = 1500 * time.Millisecond
								}
							}
							hp.drainUntil = now.Add(drainDur)
							hp.congested = true
							hp.probingUp = false
							hp.plateauStreak = 0
							hp.kneeStreak = 0
							hp.rttBloatStreak = 0
							hp.fecProbeActive = false
							hp.fecProbeWindows = 0
							hp.fecProbeBadWindows = 0
							hp.backoffUntil = hp.drainUntil
							hp.backoffSRTTMs = netSRTT
							cruiseDur := drainDur + time.Duration(hp.capConfirmCount)*6*time.Second
							if cruiseDur < 6*time.Second {
								cruiseDur = 6 * time.Second
							}
							if cruiseDur > 14*time.Second {
								cruiseDur = 14 * time.Second
							}
							hp.cruiseUntil = now.Add(cruiseDur)
							fecHoldDur := drainDur + time.Second
							if fecHoldDur < 2*time.Second {
								fecHoldDur = 2 * time.Second
							}
							hp.fecHoldUntil = now.Add(fecHoldDur)
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
							hp.lastLoggedTargetMbps = newMbps
							if newMbps < oldMbps-0.5 {
								tuneChg = autoTuneChange{
									oldMbps: oldMbps, newMbps: newMbps, reason: "queue-bloat",
									srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
								}
							}
						}
					}

					lossyProbeCond := !inDrain && hasSessTelemetry && hp.minSRTTMs > 0 && !srttInflated && !hp.congested && !hp.policerCapActive &&
						sampleLoss < 0.25 && hp.lossEWMA < 0.25 && continuousFlow && deliveredBps > 0 && now.After(hp.cruiseUntil)

					if !queueBackedOff && (cleanCond || lossyProbeCond) {
						// Case 1: Clean optimized route (or uncongested lossy route) — probe upward or lock onto plateau.
						if cleanCond {
							hp.hasCleanBaseline = true
							hp.cleanLossStreak = 0
						}
						hp.kneeStreak = 0
						if now.After(hp.cruiseUntil) {
							effDeliv := deliveredBps
							if hp.deliveryEWMA > effDeliv {
								effDeliv = hp.deliveryEWMA
							}
							capSettled := false
							if hp.knownWireCapBps > 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur {
								if estBottleWireBps > hp.knownWireCapBps*1.03 && (hp.minSRTTMs == 0 || netSRTT <= (hp.minSRTTMs*112)/100+10) {
									hp.knownWireCapBps = 0
									hp.capConfirmCount = 0
								} else if (hp.effectiveTargetBps > hp.knownWireCapBps*1.02 && hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*112)/100+12) ||
									(hp.effectiveTargetBps > hp.knownWireCapBps*1.15 && estBottleWireBps > 0 && estBottleWireBps <= hp.knownWireCapBps*1.03) {
									snapped := hp.knownWireCapBps * 0.96
									if snapped < floorBps {
										snapped = floorBps
									}
									hp.effectiveTargetBps = snapped
									hp.probingUp = false
									if hp.capConfirmCount < 3 {
										hp.capConfirmCount++
									}
									hp.cruiseUntil = now.Add(10 * time.Second)
									p.updateWireBpsLocked(hp)
									capSettled = true
								}
							} else if hp.knownWireCapBps == 0 && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur {
								if hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*112)/100+12 && (hp.prevProbeDelivBps <= 0 || effDeliv <= hp.prevProbeDelivBps*1.04) {
									snapped := hp.prevSafeTargetBps
									if estBottleWireBps > 0 {
										if botCap := estBottleWireBps * 0.96; snapped <= 0 || botCap < snapped {
											snapped = botCap
										}
									}
									if snapped < floorBps {
										snapped = floorBps
									}
									hp.effectiveTargetBps = snapped
									capBase := hp.effectiveTargetBps
									if estBottleWireBps > capBase {
										capBase = estBottleWireBps
									}
									hp.knownWireCapBps = capBase * 1.02
									hp.capConfirmCount = 1
									hp.probingUp = false
									hp.cruiseUntil = now.Add(8 * time.Second)
									p.updateWireBpsLocked(hp)
									capSettled = true
								}
							}
							probeSpacing := settleDur / 2
							if hp.knownWireCapBps > 0 {
								if s2 := settleDur * 2; s2 > probeSpacing {
									probeSpacing = s2
								}
								if probeSpacing < time.Second {
									probeSpacing = time.Second
								}
							} else if hp.probingUp && hp.prevProbeDelivBps > 0 && (effDeliv <= hp.prevProbeDelivBps*1.04 || (hp.minSRTTMs > 0 && netSRTT > (hp.minSRTTMs*108)/100+8)) {
								probeSpacing = settleDur
							}
							if !capSettled && cleanCond && isBulkWindow && hp.probingUp && !hp.lastProbeAt.IsZero() && now.Sub(hp.lastProbeAt) >= settleDur &&
								maxDeliveredWireBps > 0 && hp.effectiveTargetBps > maxDeliveredWireBps*1.20 {
								hp.plateauStreak++
								if hp.plateauStreak >= 3 {
									locked := maxDeliveredWireBps * 1.05
									if locked < floorBps {
										locked = floorBps
									}
									if locked > probeMax {
										locked = probeMax
									}
									oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
									newMbps := locked * 8.0 / 1_000_000.0
									hp.effectiveTargetBps = locked
									hp.probingUp = false
									hp.plateauStreak = 0
									hp.cruiseUntil = now.Add(4 * time.Second)
									hp.knownWireCapBps = maxDeliveredWireBps * 1.02
									hp.lastLoggedTargetMbps = newMbps
									tuneChg = autoTuneChange{
										oldMbps: oldMbps, newMbps: newMbps, reason: "plateau",
										srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
									}
								}
							} else if !capSettled && effDeliv >= admitRef*0.78 && hp.effectiveTargetBps < probeMax &&
								(hp.lastProbeAt.IsZero() || now.Sub(hp.lastProbeAt) >= probeSpacing) {
								hp.plateauStreak = 0
								hp.prevSafeTargetBps = hp.effectiveTargetBps
								gain := 1.08
								if hp.knownWireCapBps > 0 {
									gain = 1.08
								} else if !cleanCond {
									gain = 1.15
								} else if maxDeliveredWireBps == 0 || hp.effectiveTargetBps <= maxDeliveredWireBps*1.12 {
									gain = 1.22
								}
								nextEff := hp.effectiveTargetBps * gain
								if nextEff > probeMax {
									nextEff = probeMax
								}
								if nextEff > hp.effectiveTargetBps {
									oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
									newMbps := nextEff * 8.0 / 1_000_000.0
									hp.effectiveTargetBps = nextEff
									hp.probingUp = true
									hp.policerCapActive = false
									hp.lastProbeAt = now
									hp.prevProbeDelivBps = effDeliv
									if hp.knownWireCapBps > 0 && estBottleWireBps > hp.knownWireCapBps*1.04 {
										hp.knownWireCapBps = 0
									}
									if hp.lastLoggedTargetMbps == 0 || newMbps-hp.lastLoggedTargetMbps >= 50.0 || nextEff >= probeMax*0.999 {
										hp.lastLoggedTargetMbps = newMbps
										tuneChg = autoTuneChange{
											oldMbps: oldMbps, newMbps: newMbps, reason: "probe",
											srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
										}
									}
								}
							} else if hp.lastProbeAt.IsZero() || now.Sub(hp.lastProbeAt) >= settleDur {
								hp.plateauStreak = 0
							}
						}
					} else if !queueBackedOff && !inDrain && now.After(hp.cruiseUntil) && isBulkWindow && hp.hasCleanBaseline && (hp.probingUp || (hp.effectiveTargetBps > hp.ceilingTargetBps && (hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= max(settleDur*2, 1200*time.Millisecond)))) && (sampleLoss >= 0.02 || srttInflated) {
						// Case 2: Policer or bottleneck knee detected across 2 consecutive bulk windows — back off monotonically.
						hp.kneeStreak++
						if hp.kneeStreak >= 2 {
							hp.kneeStreak = 0
							isRTTOnly := srttInflated && sampleLoss < 0.02
							kneeBps := hp.effectiveTargetBps * 0.90
							if !isRTTOnly {
								kneeBps = hp.effectiveTargetBps * 0.88
								if maxDeliveredWireBps > 0 {
									if delivCap := maxDeliveredWireBps * 0.92; delivCap < kneeBps {
										kneeBps = delivCap
									}
								} else if hp.prevSafeTargetBps > 0 {
									if safeCap := hp.prevSafeTargetBps * 0.92; safeCap < kneeBps {
										kneeBps = safeCap
									}
								}
							}
							if stepFloor := hp.effectiveTargetBps * 0.78; kneeBps < stepFloor {
								kneeBps = stepFloor
							}
							if hp.peakDelivWireBps > 0 {
								if peakFloor := hp.peakDelivWireBps * 0.88; peakFloor < hp.effectiveTargetBps && kneeBps < peakFloor {
									kneeBps = peakFloor
								}
							}
							kneeFloor := floorBps
							if !srttInflated && !(deliveredBps > 0 && deliveredBps < hp.ceilingTargetBps*0.85) &&
								hp.effectiveTargetBps >= hp.ceilingTargetBps && hp.ceilingTargetBps > kneeFloor {
								kneeFloor = hp.ceilingTargetBps
							}
							if kneeBps < kneeFloor {
								kneeBps = kneeFloor
							}
							if kneeBps > probeMax {
								kneeBps = probeMax
							}
							oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
							newMbps := kneeBps * 8.0 / 1_000_000.0
							hp.effectiveTargetBps = kneeBps
							if maxDeliveredWireBps > hp.effectiveTargetBps {
								if hasSessTelemetry && frameFac*fecFac > 0 {
									hp.maxDeliveredBps = hp.effectiveTargetBps / (frameFac * fecFac)
								} else {
									hp.maxDeliveredBps = hp.effectiveTargetBps
								}
							}
							hp.probingUp = false
							hp.plateauStreak = 0
							hp.cleanLossStreak = 0
							hp.lastCleanLossAt = now
							if hp.tokens > 0 {
								hp.tokens = 0
							}
							reason := "policer-knee"
							if isRTTOnly {
								reason = "rtt-bloat"
								hp.cruiseUntil = now.Add(2 * time.Second)
								hp.fecHoldUntil = now.Add(1 * time.Second)
							} else {
								if hp.capConfirmCount < 3 {
									hp.capConfirmCount++
								}
								cruiseDur := time.Duration(hp.capConfirmCount) * 4 * time.Second
								if cruiseDur > 12*time.Second {
									cruiseDur = 12 * time.Second
								}
								hp.cruiseUntil = now.Add(cruiseDur)
								hp.fecHoldUntil = now.Add(1500 * time.Millisecond)
								capBase := kneeBps
								if maxDeliveredWireBps > capBase {
									capBase = maxDeliveredWireBps
								}
								hp.knownWireCapBps = capBase * 1.02
							}
							p.updateWireBpsLocked(hp)
							p.syncKCPBucketLocked(hp, true)
							hp.lastLoggedTargetMbps = newMbps
							tuneChg = autoTuneChange{
								oldMbps: oldMbps, newMbps: newMbps, reason: reason,
								srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
							}
						}
					} else if !queueBackedOff && hp.hasCleanBaseline && isBulkWindow && !hp.probingUp && sampleLoss >= 0.05 {
						// Case 3: Persistent random loss -> hand back to lossy Brutal regime.
						// Guard with fecHoldUntil and >=250ms spacing so draining high-RTT probe
						// bursts cannot wipe hasCleanBaseline inside a single RTT.
						hp.kneeStreak = 0
						if (hp.fecHoldUntil.IsZero() || !now.Before(hp.fecHoldUntil)) &&
							(hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
							hp.lastCleanLossAt = now
							hp.cleanLossStreak++
							if hp.cleanLossStreak >= 2 {
								hp.hasCleanBaseline = false
								if !hp.policerCapActive && hp.capConfirmCount == 0 {
									hp.knownWireCapBps = 0
								}
							}
						}
					} else if !queueBackedOff && hp.hasCleanBaseline && isBulkWindow && !hp.probingUp && sampleLoss >= 0.02 {
						hp.kneeStreak = 0
						if (hp.fecHoldUntil.IsZero() || !now.Before(hp.fecHoldUntil)) &&
							(hp.lastCleanLossAt.IsZero() || now.Sub(hp.lastCleanLossAt) >= 250*time.Millisecond) {
							hp.lastCleanLossAt = now
							hp.cleanLossStreak++
							if hp.cleanLossStreak >= 3 {
								hp.hasCleanBaseline = false
								if !hp.policerCapActive && hp.capConfirmCount == 0 {
									hp.knownWireCapBps = 0
								}
							}
						}
					} else {
						hp.kneeStreak = 0
					}
				}

				if !queueBackedOff && (!p.autoTune || !hp.hasCleanBaseline) && !hp.fecProbeActive {
					if hp.policerCapActive && isBulkWindow && now.After(hp.cruiseUntil) {
						// While holding a learned cold-start policer wire cap, gently hill-climb
						// when loss is low (<5%) and trim slightly if loss rises (>=12%) so we
						// recover any rollback undershoot without re-triggering a policer avalanche.
						if sampleLoss < 0.05 && hp.knownWireCapBps > 0 && hp.effectiveTargetBps < hp.ceilingTargetBps {
							nextCap := hp.knownWireCapBps * 1.08
							nextEff := hp.effectiveTargetBps * 1.08
							if nextEff > hp.ceilingTargetBps {
								nextEff = hp.ceilingTargetBps
							}
							hp.knownWireCapBps = nextCap
							hp.effectiveTargetBps = nextEff
							hp.cruiseUntil = now.Add(1500 * time.Millisecond)
							p.syncKCPBucketLocked(hp, false)
						} else if sampleLoss >= 0.12 && hp.knownWireCapBps > 0 {
							curFac := p.fecFactorForHost(hp, int(hp.activeFECPct.Load()))
							minCap := floorBps * curFac
							nextCap := hp.knownWireCapBps * 0.94
							if nextCap < minCap {
								nextCap = minCap
							}
							hp.knownWireCapBps = nextCap
							if nextEff := nextCap; nextEff < hp.effectiveTargetBps {
								if nextEff < floorBps {
									nextEff = floorBps
								}
								hp.effectiveTargetBps = nextEff
							}
							hp.cruiseUntil = now.Add(3 * time.Second)
							p.syncKCPBucketLocked(hp, true)
						}
					}
					overloadLoss := p.maxLoss + 0.05
					if overloadSampleLoss > overloadLoss && hp.deliveryEWMA > 0 && hp.wireBps > ewmaDelivWireBps*1.40 {
						hp.overloadStreak++
						hp.recoverStreak = 0
						if hp.overloadStreak >= 3 {
							oldMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
							newEff := hp.effectiveTargetBps * 0.85
							adjFloor := floorBps
							if delivFloor := ewmaDelivWireBps * 0.85; delivFloor > adjFloor {
								adjFloor = delivFloor
							}
							if newEff < adjFloor {
								newEff = adjFloor
							}
							if newEff < hp.effectiveTargetBps {
								hp.effectiveTargetBps = newEff
							}
							// If sustained >55% loss persists even as target nears delivered rate,
							// shed excess FEC and cap wireBps below inferred port capacity.
							if hp.effectiveTargetBps <= ewmaDelivWireBps*1.25 {
								curFEC := int(hp.activeFECPct.Load())
								rbFEC := curFEC
								if rbFEC > 20 && hp.fecPinPct < 0 {
									rbFEC = 20
									p.setActiveFECLocked(hp, rbFEC)
									if fecChg.oldPct == fecChg.newPct {
										fecChg = fecChange{oldPct: curFEC, newPct: rbFEC, reason: "overload-cap", loss: sampleLoss}
									}
								}
								rbFac := p.fecFactorForHost(hp, rbFEC)
								estCap := hp.deliveryEWMA * rbFac * 0.92
								if hasSessTelemetry {
									estCap *= frameFac
								}
								if minCap := floorBps * rbFac; estCap < minCap {
									estCap = minCap
								}
								hp.knownWireCapBps = estCap
								hp.policerCapActive = true
								hp.fecFloorPct = 0
								hp.fecFloorUntil = time.Time{}
								hp.fecWarmupDone = true
								hp.fecDownSince = now
								hp.fecPolicerCapPct = rbFEC
								hp.fecPolicerCapUntil = now.Add(15 * time.Second)
								hp.fecHoldUntil = now.Add(3 * time.Second)
								hp.cruiseUntil = now.Add(1500 * time.Millisecond)
								if targetCap := estCap; targetCap < hp.effectiveTargetBps {
									if targetCap < floorBps {
										targetCap = floorBps
									}
									hp.effectiveTargetBps = targetCap
								}
								if hp.lossEWMA > 0.01 {
									hp.lossEWMA = 0.01
								}
								if hp.tokens > 0 {
									hp.tokens = 0
								}
								newMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
								if tuneChg.reason == "" && newMbps < oldMbps-0.5 {
									hp.lastLoggedTargetMbps = newMbps
									tuneChg = autoTuneChange{
										oldMbps: oldMbps, newMbps: newMbps, reason: "overload-cap",
										srttMs: hp.lastSRTTMs, delivMbps: deliveredBps * 8.0 / 1_000_000.0, loss: sampleLoss,
									}
								}
							}
							p.syncKCPBucketLocked(hp, true)
							hp.overloadStreak = 0
						}
					} else if !hp.policerCapActive && hp.knownWireCapBps == 0 && !inDrain && now.After(hp.cruiseUntil) && sampleLoss < 0.32 && hp.effectiveTargetBps < hp.ceilingTargetBps {
						hp.recoverStreak++
						hp.overloadStreak = 0
						if hp.recoverStreak >= 3 {
							newEff := hp.effectiveTargetBps * 1.15
							if newEff > hp.ceilingTargetBps {
								newEff = hp.ceilingTargetBps
							}
							hp.effectiveTargetBps = newEff
							p.syncKCPBucketLocked(hp, false)
							hp.recoverStreak = 0
						}
					} else {
						hp.overloadStreak = 0
						hp.recoverStreak = 0
					}
				}

				p.updateWireBpsLocked(hp)
			}
		}

		if netSRTT > 0 {
			hp.prevNetSRTTMs = netSRTT
		}
		if p.autoTune {
			curWireBps = hp.wireBps
			curLossEWMA = hp.lossEWMA
			curMinSRTT = hp.minSRTTMs
			curAppliedWnd = hp.appliedWnd
			curAppliedInt = hp.appliedInterval
			curInStartup = hp.bbrStarted && hp.bbrState == bbrStartup
			curHasWireCap = !curInStartup && (hp.knownWireCapBps > 0 || hp.congested)
			if curInStartup && hp.startupCapBps > curWireBps {
				curWireBps = hp.startupCapBps
			}
			if curHasWireCap {
				capRef := hp.knownWireCapBps
				if hp.effectiveTargetBps > capRef {
					capRef = hp.effectiveTargetBps
				}
				if capRef > 0 {
					curWireBps = capRef
				}
			}
		}
	}

	// 3. Shared per-host token-bucket pacing calculation with adaptive micro-batch quantum.
	if hp.wireBps <= 0 {
		hk := hp.hostKey
		hp.mu.Unlock()
		p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
		p.logAutoTune(hk, tuneChg)
		if winClosed && p.autoTune && nSess > 0 && avgSRTT > 0 {
			tuneSRTT := netSRTT
			if tuneSRTT <= 0 {
				tuneSRTT = avgSRTT
			}
			p.applyKCPWindowAndInterval(hp, sessBuf[:nSess], tuneSRTT, maxRTTVar, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, curHasWireCap, curInStartup)
		}
		return 0
	}
	dt := now.Sub(hp.lastRefill).Seconds()
	maxBurst := p.hostBurstForLocked(hp, hp.wireBps)
	if dt > 0 {
		hp.tokens += dt * hp.wireBps
		if hp.tokens > maxBurst {
			hp.tokens = maxBurst
		}
		hp.lastRefill = now
	}

	need := float64(wireBytes)
	hp.tokens -= need
	var waitDur time.Duration
	if hp.tokens < 0 {
		// Adaptive micro-batch quantum: ~1.5ms of wire rate (min 8 segments, capped at
		// min(maxBurst/2, 24 KiB)) so 50-300 Mbps links amortize SYS_SENDMMSG syscalls
		// across 8-18 frames without introducing perceptible RTT jitter.
		quantum := hp.wireBps * 0.0015
		if minQ := p.segPayloadB * 8; quantum < minQ {
			quantum = minQ
		}
		if quantum > 24*1024 {
			quantum = 24 * 1024
		}
		if halfBurst := maxBurst * 0.5; halfBurst > 0 && quantum > halfBurst {
			quantum = halfBurst
		}
		if quantum < need && need <= maxBurst {
			quantum = need
		}
		debt := -hp.tokens
		if debt >= quantum {
			waitDur = time.Duration((debt / hp.wireBps) * float64(time.Second))
			// Clamp individual packet wait so sudden pauses never stall shutdown.
			if waitDur > 50*time.Millisecond {
				waitDur = 50 * time.Millisecond
				hp.tokens = -hp.wireBps * 0.050
			}
		}
	}
	hk := hp.hostKey
	hp.mu.Unlock()
	p.logFECTransition(hk, fecChg.oldPct, fecChg.newPct, fecChg.reason, fecChg.loss)
	p.logAutoTune(hk, tuneChg)
	if winClosed && p.autoTune && nSess > 0 && avgSRTT > 0 {
		tuneSRTT := netSRTT
		if tuneSRTT <= 0 {
			tuneSRTT = avgSRTT
		}
		p.applyKCPWindowAndInterval(hp, sessBuf[:nSess], tuneSRTT, maxRTTVar, curWireBps, curTxBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, curHasWireCap, curInStartup)
	}
	return waitDur
}

func (p *PacedPacketConn) applyKCPWindowAndInterval(hp *hostPacer, sessions []*kcp.UDPSession, avgSRTT, maxRTTVar int32, curWireBps, txBps, curLossEWMA float64, curMinSRTT int32, curAppliedWnd, curAppliedInt int, hasWireCap bool, inStartup bool) {
	refSRTT := avgSRTT
	if curMinSRTT > 0 && refSRTT > curMinSRTT*2 {
		refSRTT = curMinSRTT * 2
	}
	refMs := refSRTT
	if refMs < 30 {
		refMs = 30
	}
	bdpMult := 2.4
	if inStartup {
		bdpMult = 2.2
	}
	bdpSegs := 0
	if curWireBps > 0 && p.segPayloadB > 0 {
		bdpSegs = int((curWireBps * (float64(refMs) / 1000.0) * bdpMult) / p.segPayloadB)
	}
	nPipes := len(sessions)
	if nPipes < 1 {
		nPipes = 1
	}
	perPipeBDP := (bdpSegs + nPipes - 1) / nPipes
	var wantSnd int
	if inStartup {
		floor := 128 / nPipes
		if floor < 64 {
			floor = 64
		}
		wantSnd = perPipeBDP
		if wantSnd < floor {
			wantSnd = floor
		}
	} else if hasWireCap {
		floor := 192 / nPipes
		if floor < 64 {
			floor = 64
		}
		wantSnd = perPipeBDP
		if wantSnd < floor {
			wantSnd = floor
		}
	} else {
		floor := 1024 / nPipes
		if floor < 512 {
			floor = 512
		}
		wantSnd = p.baseSndWnd
		if perPipeBDP > wantSnd {
			wantSnd = perPipeBDP
		}
		if wantSnd < floor {
			wantSnd = floor
		}
	}
	if wantSnd > maxSafeKCPWindow {
		wantSnd = maxSafeKCPWindow
	}
	wantRcv := p.baseRcvWnd
	if bdpSegs > wantRcv {
		wantRcv = bdpSegs
	}
	if wantRcv < wantSnd {
		wantRcv = wantSnd
	}
	if wantRcv < 8192 {
		wantRcv = 8192
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}

	bulkInt := int(avgSRTT) / 2
	if bulkInt < 25 {
		bulkInt = 25
	}
	if bulkInt > 90 {
		bulkInt = 90
	}
	enterBulk := txBps >= 4*1024*1024 && avgSRTT >= 50 && curLossEWMA < 0.035
	stayBulkCond := avgSRTT >= 40 && curLossEWMA < 0.05

	diffWnd := wantSnd - curAppliedWnd
	if diffWnd < 0 {
		diffWnd = -diffWnd
	}
	wndThresh := curAppliedWnd / 4
	minThresh := 128
	if inStartup {
		minThresh = 64
	}
	if wndThresh < minThresh {
		wndThresh = minThresh
	}
	if wndThresh > 1024 {
		wndThresh = 1024
	}
	needWnd := curAppliedWnd == 0 || diffWnd >= wndThresh

	now := time.Now()
	hp.mu.Lock()
	hp.lastTxBps = txBps
	hp.lastTxAt = now
	curAppliedInt = hp.appliedInterval
	stayBulk := curAppliedInt > 10 && stayBulkCond
	wantInt := curAppliedInt
	if !p.fixedInterval {
		switch {
		case enterBulk:
			hp.lowTxStreak = 0
			wantInt = bulkInt
		case stayBulk:
			if txBps < 256*1024 {
				hp.lowTxStreak = 2
			} else if txBps < 1024*1024 {
				hp.lowTxStreak++
			} else {
				hp.lowTxStreak = 0
			}
			if hp.lowTxStreak >= 2 {
				wantInt = 10
				hp.lowTxStreak = 0
			}
		default:
			hp.lowTxStreak = 0
			wantInt = 10
		}
	}
	needInt := !p.fixedInterval && wantInt > 0 && wantInt != curAppliedInt
	if needWnd {
		hp.appliedWnd = wantSnd
		hp.appliedRcvWnd = wantRcv
	}
	if needInt {
		hp.appliedInterval = wantInt
	}
	needACK := false
	wantACKNoDelay := hp.appliedACKNoDelay
	if !p.fixedACKNoDelay && p.autoTune {
		recentRxBps := 0.0
		if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 1500*time.Millisecond {
			recentRxBps = hp.lastRxBps
		}
		if wantInt > 10 || txBps >= 512*1024 || recentRxBps >= 512*1024 {
			hp.lowACKStreak = 0
			wantACKNoDelay = false
		} else if txBps < 128*1024 && recentRxBps < 128*1024 {
			if txBps < 32*1024 {
				hp.lowACKStreak = 2
			} else {
				hp.lowACKStreak++
			}
			if hp.lowACKStreak >= 2 {
				wantACKNoDelay = true
				hp.lowACKStreak = 0
			}
		} else {
			hp.lowACKStreak = 0
		}
		if wantACKNoDelay != hp.appliedACKNoDelay {
			hp.appliedACKNoDelay = wantACKNoDelay
			needACK = true
		}
	}
	hp.mu.Unlock()

	if !needWnd && !needInt && !needACK {
		return
	}
	for _, s := range sessions {
		if needWnd {
			s.SetWindowSize(wantSnd, wantRcv)
		}
		if needInt {
			s.SetNoDelay(1, wantInt, p.baseResend, 1)
		}
		if needACK {
			s.SetACKNoDelay(wantACKNoDelay)
		}
	}
}

func (p *PacedPacketConn) tuneKCPSessions(hp *hostPacer, sessions []*kcp.UDPSession, now time.Time, curWireBps, txBps, curLossEWMA float64, curMinSRTT int32, curAppliedWnd, curAppliedInt int) {
	var sumSRTT int64
	var cntSRTT int64
	var maxRTTVar int32
	for _, s := range sessions {
		srtt := s.GetSRTT()
		if srtt > 0 {
			sumSRTT += int64(srtt)
			cntSRTT++
			if rv := s.GetSRTTVar(); rv > maxRTTVar {
				maxRTTVar = rv
			}
		}
	}
	if cntSRTT == 0 {
		return
	}
	avgSRTT := int32(sumSRTT / cntSRTT)
	p.applyKCPWindowAndInterval(hp, sessions, avgSRTT, maxRTTVar, curWireBps, txBps, curLossEWMA, curMinSRTT, curAppliedWnd, curAppliedInt, false, false)
}

func (p *PacedPacketConn) maybeExpandRxWindow(hp *hostPacer, rxBps float64) {
	var sessBuf [8]*kcp.UDPSession
	nSess := 0
	hp.mu.Lock()
	for s := range hp.sessions {
		sessBuf[nSess] = s
		nSess++
		if nSess == len(sessBuf) {
			break
		}
	}
	curAppliedWnd := hp.appliedWnd
	curAppliedRcv := hp.appliedRcvWnd
	if curAppliedRcv <= 0 {
		curAppliedRcv = p.baseRcvWnd
	}
	curWireBps := hp.wireBps
	minSRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if nSess == 0 {
		return
	}

	var sumSRTT, cntSRTT int64
	for _, s := range sessBuf[:nSess] {
		if srtt := s.GetSRTT(); srtt > 0 {
			sumSRTT += int64(srtt)
			cntSRTT++
		}
	}
	avgSRTT := minSRTT
	if cntSRTT > 0 {
		avgSRTT = int32(sumSRTT / cntSRTT)
	}
	if avgSRTT <= 0 {
		return
	}
	refBps := rxBps
	if curWireBps > refBps {
		refBps = curWireBps
	}
	if refBps <= 0 || p.segPayloadB <= 0 {
		return
	}
	bdpSegs := int((refBps * (float64(avgSRTT) / 1000.0) * 3.0) / p.segPayloadB)
	curSnd := curAppliedWnd
	if curSnd <= 0 {
		curSnd = 1024
	}
	wantRcv := p.baseRcvWnd
	if bdpSegs > wantRcv {
		wantRcv = bdpSegs
	}
	if wantRcv < curSnd {
		wantRcv = curSnd
	}
	if wantRcv > maxSafeKCPWindow {
		wantRcv = maxSafeKCPWindow
	}
	if wantRcv <= curAppliedRcv+256 {
		return
	}

	hp.mu.Lock()
	if wantRcv > hp.appliedRcvWnd {
		hp.appliedRcvWnd = wantRcv
	}
	hp.mu.Unlock()
	for _, s := range sessBuf[:nSess] {
		s.SetWindowSize(curSnd, wantRcv)
	}
}

func (p *PacedPacketConn) prepareOutgoingPacket(b []byte, addr net.Addr) (bool, bool, time.Duration) {
	if p.closed.Load() {
		return true, false, 0
	}
	isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(b)
	if isParity && p.autoFEC && parityIdx >= 0 {
		ps := p.getPeer(addr)
		// Never prune parity shards after a long idle pause (>= fecIdleReset without
		// continuous flow); restore full configured FEC so first packets of new requests
		// stay protected.
		lastFlow := ps.host.lastFlowNs.Load()
		if lastFlow > 0 && p.fecIdleReset > 0 && (time.Now().UnixNano()-lastFlow) >= p.fecIdleReset.Nanoseconds() {
			ps.host.mu.Lock()
			chg := p.resetIdleFECLocked(ps.host, time.Now())
			hk := ps.host.hostKey
			ps.host.mu.Unlock()
			p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
		}
		fecPct := int(ps.host.activeFECPct.Load())
		if !p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, ds, pr) {
			p.prunedFECPkts.Add(1)
			return false, false, 0
		}
		p.pacedPkts.Add(1)
		return true, false, p.paceWait(ps, len(b), false, 0)
	}
	if isACK {
		p.bypassedACKs.Add(1)
		return true, true, 0
	}
	p.pacedPkts.Add(1)
	return true, false, p.paceWait(p.getPeer(addr), len(b), isPush, sn)
}

func (p *PacedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	send, isACK, waitDur := p.prepareOutgoingPacket(b, addr)
	if !send {
		return len(b), nil
	}
	if waitDur > 0 {
		waitPacingTimer(waitDur, p.doneCh)
	}
	n, err := p.PacketConn.WriteTo(b, addr)
	if err == nil && isACK && !p.closed.Load() {
		dup := int(p.getPeer(addr).host.ackDupCount.Load())
		for c := 0; c < dup; c++ {
			_, _ = p.PacketConn.WriteTo(b, addr)
		}
	}
	return n, err
}

func (p *PacedPacketConn) flushWriteBatch(msgs []ipv4.Message) error {
	if len(msgs) == 0 {
		return nil
	}
	if p.batchConn != nil {
		for len(msgs) > 0 {
			n, err := p.batchConn.WriteBatch(msgs, 0)
			if err != nil {
				return err
			}
			if n <= 0 {
				break
			}
			msgs = msgs[n:]
		}
		return nil
	}
	var scratch [1600]byte
	for i := range msgs {
		var payload []byte
		if len(msgs[i].Buffers) == 1 {
			payload = msgs[i].Buffers[0]
		} else if len(msgs[i].Buffers) > 1 {
			off := 0
			for _, buf := range msgs[i].Buffers {
				off += copy(scratch[off:], buf)
			}
			payload = scratch[:off]
		}
		if _, err := p.PacketConn.WriteTo(payload, msgs[i].Addr); err != nil {
			return err
		}
	}
	return nil
}

type pacedBatchState struct {
	outBuf  [64]ipv4.Message
	scratch [1600]byte
	snBuf   [64]uint32
}

var pacedBatchPool = sync.Pool{
	New: func() any { return new(pacedBatchState) },
}

func (p *PacedPacketConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if p.closed.Load() {
		if err := p.flushWriteBatch(ms); err != nil {
			return 0, err
		}
		return len(ms), nil
	}

	st := pacedBatchPool.Get().(*pacedBatchState)
	maxOut := 0
	defer func() {
		for i := 0; i < maxOut; i++ {
			st.outBuf[i] = ipv4.Message{}
		}
		pacedBatchPool.Put(st)
	}()

	now := time.Now()
	nowNs := now.UnixNano()
	const maxRunBytes = 24 * 1024

	var cachedAddr net.Addr
	var cachedPS *peerSession
	outN := 0
	runBytes := 0
	runPkts := 0
	pushN := 0
	prunedN := 0
	bypassedN := 0

	flushRun := func() error {
		if prunedN > 0 {
			p.prunedFECPkts.Add(uint64(prunedN))
			prunedN = 0
		}
		if bypassedN > 0 {
			p.bypassedACKs.Add(uint64(bypassedN))
			bypassedN = 0
		}
		if outN == 0 {
			return nil
		}
		if outN > maxOut {
			maxOut = outN
		}

		var waitDur time.Duration
		if runPkts > 0 && cachedPS != nil {
			p.pacedPkts.Add(uint64(runPkts))
			var newCount, retransCount int
			if pushN > 0 {
				cachedPS.snMu.Lock()
				for j := 0; j < pushN; j++ {
					sn := st.snBuf[j]
					if !cachedPS.hasMaxSN {
						cachedPS.hasMaxSN = true
						cachedPS.maxSN = sn
						newCount++
					} else if int32(sn-cachedPS.maxSN) > 0 {
						cachedPS.maxSN = sn
						newCount++
					} else {
						retransCount++
					}
				}
				if cachedPS.hasMaxSN {
					cachedPS.txMaxSN.Store(cachedPS.maxSN)
				}
				cachedPS.snMu.Unlock()
			}
			waitDur = p.paceWaitBatch(cachedPS, now, runBytes, runPkts, pushN, newCount, retransCount)
		}

		err := p.flushWriteBatch(st.outBuf[:outN])
		outN = 0
		runBytes = 0
		runPkts = 0
		pushN = 0
		if err != nil {
			return err
		}
		if waitDur > 0 {
			waitPacingTimer(waitDur, p.doneCh)
			now = time.Now()
			nowNs = now.UnixNano()
		}
		return nil
	}

	for i := range ms {
		var payload []byte
		if len(ms[i].Buffers) == 1 {
			payload = ms[i].Buffers[0]
		} else if len(ms[i].Buffers) > 1 {
			off := 0
			for _, buf := range ms[i].Buffers {
				off += copy(st.scratch[off:], buf)
			}
			payload = st.scratch[:off]
		}

		addr := ms[i].Addr
		if cachedPS != nil && addr != cachedAddr && outN > 0 {
			if err := flushRun(); err != nil {
				return i, err
			}
		}

		isACK, isPush, sn, isParity, groupIdx, parityIdx, ds, pr := p.inspectOutgoing(payload)
		if isParity && p.autoFEC && parityIdx >= 0 {
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			lastFlow := cachedPS.host.lastFlowNs.Load()
			if lastFlow > 0 && p.fecIdleReset > 0 && (nowNs-lastFlow) >= p.fecIdleReset.Nanoseconds() {
				cachedPS.host.mu.Lock()
				chg := p.resetIdleFECLocked(cachedPS.host, now)
				hk := cachedPS.host.hostKey
				cachedPS.host.mu.Unlock()
				p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
			}
			fecPct := int(cachedPS.host.activeFECPct.Load())
			if !p.shouldEmitParityShards(groupIdx, parityIdx, fecPct, ds, pr) {
				prunedN++
				continue
			}
			st.outBuf[outN] = ms[i]
			outN++
			runPkts++
			runBytes += len(payload)
		} else if isACK {
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			bypassedN++
			copies := 1 + int(cachedPS.host.ackDupCount.Load())
			for c := 0; c < copies; c++ {
				st.outBuf[outN] = ms[i]
				outN++
				if outN == len(st.outBuf) {
					if err := flushRun(); err != nil {
						return i, err
					}
				}
			}
		} else {
			if cachedPS == nil || addr != cachedAddr {
				cachedPS = p.getPeer(addr)
				cachedAddr = addr
			}
			st.outBuf[outN] = ms[i]
			outN++
			runPkts++
			runBytes += len(payload)
			if isPush {
				st.snBuf[pushN] = sn
				pushN++
			}
		}

		if outN == len(st.outBuf) || runBytes >= maxRunBytes {
			if err := flushRun(); err != nil {
				return i, err
			}
		}
	}

	if err := flushRun(); err != nil {
		return len(ms) - outN, err
	}
	return len(ms), nil
}

func (p *PacedPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	var count int
	var err error
	if p.batchConn != nil {
		count, err = p.batchConn.ReadBatch(ms, flags)
	} else {
		var n int
		var addr net.Addr
		n, addr, err = p.PacketConn.ReadFrom(ms[0].Buffers[0])
		if err == nil {
			ms[0].N = n
			ms[0].Addr = addr
			count = 1
		}
	}
	if count > 0 {
		var cachedAddr net.Addr
		var cachedPS *peerSession
		for i := 0; i < count; i++ {
			n := ms[i].N
			addr := ms[i].Addr
			if n <= 0 || addr == nil || len(ms[i].Buffers) == 0 {
				continue
			}
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := p.inspectIncoming(ms[i].Buffers[0][:n])
			if !hasUNA && !p.autoTune && !isFECData && !isFECParity && !isBypass && !isPush {
				continue
			}
			if addr != cachedAddr {
				cachedPS = p.getPeerReadOnly(addr)
				cachedAddr = addr
			}
			if cachedPS != nil {
				p.recordIncomingPacketForPeer(cachedPS, una, n, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
			}
		}
	}
	return count, err
}

func (p *PacedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && addr != nil {
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := p.inspectIncoming(b[:n])
		if hasUNA || p.autoTune || isFECData || isFECParity || isBypass || isPush {
			p.recordIncomingPacket(addr, una, n, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
		}
	}
	return n, addr, err
}

func (p *PacedPacketConn) inspectIncoming(pkt []byte) (una uint32, hasUNA bool, isFECData bool, isFECParity bool, isBypass bool, isPush bool, pushSN uint32) {
	off := 0
	if p.fecEnabled {
		if len(pkt) < fecHeaderLen {
			return 0, false, false, false, false, false, 0
		}
		fecRaw := binary.LittleEndian.Uint16(pkt[4:6])
		if fecRaw == fecTypeBypass {
			isBypass = true
			off = fecHeaderLen + 2
		} else {
			fecType := fecRaw & 0x00ff
			if fecType == fecTypeParity || fecType == fecTypeTailParity {
				return 0, false, false, true, false, false, 0
			}
			if fecType == fecTypeHARQParity || fecType == fecTypeHARQTailParity {
				return 0, false, false, false, false, false, 0
			}
			if fecType == fecTypeData {
				isFECData = true
				off = fecHeaderLen + 2
			}
		}
	}
	if len(pkt) < off+kcpMinHeader {
		return 0, false, isFECData, false, isBypass, false, 0
	}
	end := len(pkt)
	if off == fecHeaderLen+2 {
		if sz := int(binary.LittleEndian.Uint16(pkt[fecHeaderLen : fecHeaderLen+2])); sz >= 2 && off+sz-2 < end {
			end = off + sz - 2
		}
	}
	una = binary.LittleEndian.Uint32(pkt[off+16 : off+20])
	if sn, ok := firstKCPPushSN(pkt[off:end]); ok {
		return una, true, isFECData, false, isBypass, true, sn
	}
	return una, true, isFECData, false, isBypass, false, 0
}

// firstKCPPushSN returns the sequence number of the first KCP PUSH segment in kcpBuf.
// It checks the leading segment directly and only walks subsequent framed segments when
// non-PUSH control segments (ACK/WASK/WINS) are coalesced ahead of a PUSH segment.
func firstKCPPushSN(kcpBuf []byte) (uint32, bool) {
	if len(kcpBuf) < kcpMinHeader {
		return 0, false
	}
	if kcpBuf[4] == kcpCmdPush {
		return binary.LittleEndian.Uint32(kcpBuf[12:16]), true
	}
	pos := 0
	for pos+kcpMinHeader <= len(kcpBuf) {
		cmd := kcpBuf[pos+4]
		segLen := binary.LittleEndian.Uint32(kcpBuf[pos+20 : pos+24])
		next := uint64(pos) + uint64(kcpMinHeader) + uint64(segLen)
		if next > uint64(len(kcpBuf)) {
			return 0, false
		}
		if cmd == kcpCmdPush {
			return binary.LittleEndian.Uint32(kcpBuf[pos+12 : pos+16]), true
		}
		if cmd != kcpCmdAck && cmd != kcpCmdWask && cmd != kcpCmdWins {
			return 0, false
		}
		pos = int(next)
	}
	return 0, false
}

func (p *PacedPacketConn) getPeerReadOnly(addr net.Addr) *peerSession {
	p.peersMu.RLock()
	ps := p.peers[addr.String()]
	p.peersMu.RUnlock()
	return ps
}

func (p *PacedPacketConn) recordIncomingPacket(addr net.Addr, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN uint32) {
	ps := p.getPeerReadOnly(addr)
	if ps == nil {
		return
	}
	p.recordIncomingPacketForPeer(ps, una, pktBytes, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
}

func (p *PacedPacketConn) recordIncomingPacketForPeer(ps *peerSession, una uint32, pktBytes int, hasUNA, isFECData, isFECParity, isBypass, isPush bool, pushSN uint32) {
	if isBypass && isPush {
		ps.host.rxObservedFECPct.Store(0)
	} else if isFECParity {
		ps.host.rxFECParity.Add(1)
	} else if isFECData {
		dTotal := ps.host.rxFECData.Add(1)
		if dTotal&63 == 0 {
			prevD := ps.host.rxLastFECData.Swap(dTotal)
			pTotal := ps.host.rxFECParity.Load()
			prevP := ps.host.rxLastFECParity.Swap(pTotal)
			if dd := dTotal - prevD; dd >= 32 {
				dp := pTotal - prevP
				pct := int((dp*100 + dd/2) / dd)
				if pct > extMaxFECPct {
					pct = extMaxFECPct
				}
				ps.host.rxObservedFECPct.Store(int32(pct))
			}
		}
	}
	var nowNs int64
	if isPush {
		ps.rxSNMu.Lock()
		var expect, missing, reordered uint64
		if !ps.rxHasMaxSN {
			ps.rxHasMaxSN = true
			ps.rxMaxSN = pushSN
			ps.rxMaxSNTimeNs = 0
			ps.rxSeenMask = 1
			expect = 1
		} else {
			diff := int32(pushSN - ps.rxMaxSN)
			if diff > 0 && diff <= 256 {
				if diff >= 64 {
					ps.rxSeenMask = 1
				} else {
					ps.rxSeenMask = (ps.rxSeenMask << uint(diff)) | 1
				}
				ps.rxMaxSN = pushSN
				expect = uint64(diff)
				missing = uint64(diff - 1)
			} else if diff > 256 {
				ps.rxMaxSN = pushSN
				ps.rxSeenMask = 1
			} else if diff < 0 && -diff <= 48 {
				nowNs = time.Now().UnixNano()
				if ps.rxMaxSNTimeNs == 0 || nowNs-ps.rxMaxSNTimeNs <= 25_000_000 {
					bit := uint64(1) << uint(-diff)
					if ps.rxSeenMask&bit == 0 {
						ps.rxSeenMask |= bit
						reordered = 1
					}
				}
			}
		}
		ps.rxPendingExp += expect
		ps.rxPendingMiss += missing
		ps.rxPendingReord += reordered
		var fExp, fMiss, fReord uint64
		flush := (ps.rxTotalFlushed < 64 && ps.rxPendingExp >= 8) || ps.rxPendingExp >= 32
		if flush {
			fExp = ps.rxPendingExp
			fMiss = ps.rxPendingMiss
			fReord = ps.rxPendingReord
			ps.rxPendingExp = 0
			ps.rxPendingMiss = 0
			ps.rxPendingReord = 0
			ps.rxTotalFlushed += fExp
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			ps.rxMaxSNTimeNs = nowNs
		}
		ps.rxSNMu.Unlock()
		if flush {
			var sessBuf [8]*kcp.UDPSession
			nSess := 0
			var tailP uint32
			ps.host.mu.Lock()
			if fMiss > 0 && fReord > 0 {
				cancel := fMiss
				if fReord < cancel {
					cancel = fReord
				}
				fMiss -= cancel
				fReord -= cancel
			}
			if fReord > 0 {
				ps.host.rxLossTracker.SubtractReorder(fReord)
			}
			if fExp > 0 {
				deliv := uint64(0)
				if fExp > fMiss {
					deliv = fExp - fMiss
				}
				ps.host.rxLossTracker.Observe(deliv, fMiss)
			}
			if ps.host.rxLossTracker.HasSample() {
				ps.host.rxRawLossEWMA = ps.host.rxLossTracker.Loss()
				ps.host.rxLossHasSample.Store(true)
				p.updateAckDupLocked(ps.host)
				tailP = p.tailLossPermilleLocked(ps.host)
				if p.autoFEC && ps.host.fecPinPct < 0 && (ps.host.dynamicFEC.Load() || ps.host.extFEC.Load()) && ps.host.lastFlowNs.Load() == 0 {
					maxPct := p.maxFECPctForHost(ps.host)
					var wantAckFEC int
					if ps.host.extFEC.Load() {
						nP := kcp.MinFECParityForConfidence(40, ps.host.rxRawLossEWMA, 0.95, 38)
						wantAckFEC = (nP*100 + 39) / 40
						if wantAckFEC > maxPct {
							wantAckFEC = maxPct
						}
					} else {
						wantAckFEC = p.desiredFECPctForMax(ps.host.rxRawLossEWMA, maxPct)
					}
					if wantAckFEC > int(ps.host.activeFECPct.Load()) {
						p.setActiveFECLocked(ps.host, wantAckFEC)
					}
				}
				for s := range ps.host.sessions {
					sessBuf[nSess] = s
					nSess++
					if nSess == len(sessBuf) {
						break
					}
				}
			}
			ps.host.mu.Unlock()
			for i := 0; i < nSess; i++ {
				sessBuf[i].SetFECTailLossPermille(tailP)
			}
			p.maybeSendOOBLossReport(ps.host, nowNs)
		}
	}
	if hasUNA {
		if !ps.hasRxUNA.Load() {
			ps.rxUNA.Store(una)
			ps.hasRxUNA.Store(true)
		} else {
			for {
				cur := ps.rxUNA.Load()
				delta := int32(una - cur)
				if delta <= 0 {
					break
				}
				if ps.rxUNA.CompareAndSwap(cur, una) {
					if delta < 65536 {
						ps.host.winAckedSegs.Add(uint64(delta))
					}
					break
				}
			}
		}
	}
	if p.autoTune && pktBytes > 0 {
		ps.host.rxBytesWin.Add(uint64(pktBytes))
		if ps.host.rxPktsWin.Add(1)&63 == 0 {
			if nowNs == 0 {
				nowNs = time.Now().UnixNano()
			}
			prevNs := ps.host.lastRxTuneNs.Load()
			if prevNs == 0 {
				ps.host.lastRxTuneNs.CompareAndSwap(0, nowNs)
				return
			}
			if nowNs-prevNs >= 250_000_000 && ps.host.lastRxTuneNs.CompareAndSwap(prevNs, nowNs) {
				rxB := ps.host.rxBytesWin.Swap(0)
				rxBps := float64(rxB) / (float64(nowNs-prevNs) / 1e9)
				ps.host.mu.Lock()
				if rxBps > ps.host.rxPeakBps {
					ps.host.rxPeakBps = rxBps
				}
				ps.host.lastRxBps = rxBps
				ps.host.lastRxAt = time.Now()
				needRxACK := false
				wantRxACK := ps.host.appliedACKNoDelay
				var rxSessBuf [8]*kcp.UDPSession
				rxNSess := 0
				if !p.fixedACKNoDelay && p.autoTune {
					recentTxBps := 0.0
					if !ps.host.lastTxAt.IsZero() && time.Since(ps.host.lastTxAt) <= 1500*time.Millisecond {
						recentTxBps = ps.host.lastTxBps
					}
					if rxBps >= 512*1024 || ps.host.appliedInterval > 10 {
						ps.host.lowACKStreak = 0
						wantRxACK = false
					} else if rxBps < 128*1024 && recentTxBps < 128*1024 {
						ps.host.lowACKStreak++
						if ps.host.lowACKStreak >= 2 {
							wantRxACK = true
							ps.host.lowACKStreak = 0
						}
					} else {
						ps.host.lowACKStreak = 0
					}
					if wantRxACK != ps.host.appliedACKNoDelay {
						ps.host.appliedACKNoDelay = wantRxACK
						needRxACK = true
						for s := range ps.host.sessions {
							rxSessBuf[rxNSess] = s
							rxNSess++
							if rxNSess == len(rxSessBuf) {
								break
							}
						}
					}
				}
				ps.host.mu.Unlock()
				if needRxACK {
					for i := 0; i < rxNSess; i++ {
						rxSessBuf[i].SetACKNoDelay(wantRxACK)
					}
				}
				p.maybeExpandRxWindow(ps.host, rxBps)
			}
		}
	}
}

// InFlight returns the estimated number of unacknowledged KCP packets currently
// in flight to peer addr (txMaxSN - rxUNA), used by StripedConn to steer chunks
// away from pipes experiencing loss or RTO stalls.
func (p *PacedPacketConn) InFlight(addr string) int {
	p.peersMu.RLock()
	ps := p.peers[addr]
	p.peersMu.RUnlock()
	if ps == nil || !ps.hasRxUNA.Load() {
		return 0
	}
	diff := int32(ps.txMaxSN.Load() - ps.rxUNA.Load())
	if diff <= 0 {
		return 0
	}
	return int(diff)
}

func (p *PacedPacketConn) Close() error {
	if !p.closed.Swap(true) {
		close(p.doneCh)
	}
	return p.PacketConn.Close()
}

// Stats returns aggregate Brutal pacing and adaptive FEC telemetry across active hosts.
func (p *PacedPacketConn) Stats() BrutalStats {
	s := BrutalStats{
		TargetMbps:         p.targetBps * 8.0 / 1_000_000.0,
		PacedPackets:       p.pacedPkts.Load(),
		BypassedACKs:       p.bypassedACKs.Load(),
		PrunedFECPackets:   p.prunedFECPkts.Load(),
		ActiveFECPct:       p.maxFECPct,
		ActiveParityShards: p.parityShards,
	}
	now := time.Now()
	p.peersMu.RLock()
	firstHost := true
	for _, hp := range p.hosts {
		hp.mu.Lock()
		chg := p.resetIdleFECLocked(hp, now)
		hk := hp.hostKey
		if hp.effectiveTargetBps > s.EffectiveTargetMbps {
			s.EffectiveTargetMbps = hp.effectiveTargetBps
		}
		if hp.wireBps > s.WireMbps {
			s.WireMbps = hp.wireBps
		}
		if hp.lossEWMA > s.LossRatio {
			s.LossRatio = hp.lossEWMA
		}
		pct := int(hp.activeFECPct.Load())
		if firstHost || pct < s.ActiveFECPct {
			s.ActiveFECPct = pct
			s.ActiveParityShards = p.parityShardsForPct(pct)
			firstHost = false
		}
		hp.mu.Unlock()
		p.logFECTransition(hk, chg.oldPct, chg.newPct, chg.reason, chg.loss)
	}
	p.peersMu.RUnlock()
	s.EffectiveTargetMbps = s.EffectiveTargetMbps * 8.0 / 1_000_000.0
	s.WireMbps = s.WireMbps * 8.0 / 1_000_000.0
	return s
}

// HostAutoStripeMetrics summarizes live physical loss, wire capacity, and congestion
// state for a remote server IP so ClientPool can automatically select stripe_conns.
type HostAutoStripeMetrics struct {
	HasSample   bool
	RawLoss     float64
	TxLoss      float64
	WireCapMbps float64
	SRTTMs      int32
	Congested   bool
	Interactive bool
}

// AutoStripeMetrics returns the live auto-stripe metrics for serverAddr.
func (t *HostPacerTable) AutoStripeMetrics(serverAddr string) HostAutoStripeMetrics {
	if t == nil || serverAddr == "" {
		return HostAutoStripeMetrics{}
	}
	hk := serverAddr
	if h, _, err := net.SplitHostPort(serverAddr); err == nil && h != "" {
		hk = h
	}
	t.mu.RLock()
	hp := t.hosts[hk]
	t.mu.RUnlock()
	if hp == nil {
		return HostAutoStripeMetrics{}
	}
	hp.mu.Lock()
	defer hp.mu.Unlock()
	capBps := hp.knownWireCapBps
	if capBps <= 0 && hp.bbrStarted && hp.bbrState == bbrStartup {
		capBps = hp.ceilingTargetBps
		if hp.rxPeakBps > capBps {
			capBps = hp.rxPeakBps
		}
	}
	if capBps <= 0 && hp.effectiveTargetBps > 0 {
		capBps = hp.effectiveTargetBps
	}
	now := time.Now()
	everSampled := !hp.lastTxAt.IsZero() || !hp.lastRxAt.IsZero()
	hasRate := false
	maxRate := 0.0
	if !hp.lastTxAt.IsZero() && now.Sub(hp.lastTxAt) <= 3*time.Second {
		hasRate = true
		if hp.lastTxBps > maxRate {
			maxRate = hp.lastTxBps
		}
	}
	if !hp.lastRxAt.IsZero() && now.Sub(hp.lastRxAt) <= 3*time.Second {
		hasRate = true
		if hp.lastRxBps > maxRate {
			maxRate = hp.lastRxBps
		}
	}
	// Treat both recent low-rate traffic and idle gaps after prior traffic as interactive
	// so auto-stripe never flaps 1<->N between probes or web requests. Only active bulk
	// traffic (>=2 Mbps within the last 3s) allows scaling above 1 pipe.
	interactive := everSampled && (!hasRate || maxRate < 256*1024)
	return HostAutoStripeMetrics{
		HasSample:   hp.rxLossHasSample.Load(),
		RawLoss:     hp.rxRawLossEWMA,
		TxLoss:      hp.lossEWMA,
		WireCapMbps: capBps * 8.0 / 1_000_000.0,
		SRTTMs:      hp.lastSRTTMs,
		Congested:   hp.congested,
		Interactive: interactive,
	}
}

// ReinjectPolicy returns whether opportunistic head-of-line reinjection should run
// for peer addr and the RTT-scaled minimum stall age.
func (p *PacedPacketConn) ReinjectPolicy(addr net.Addr) (allow bool, minStallAge time.Duration) {
	if addr == nil {
		return false, stripeReinjectStallAge
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil {
		return false, stripeReinjectStallAge
	}
	hp.mu.Lock()
	loss := hp.lossEWMA
	if hp.rxLossHasSample.Load() && hp.rxRawLossEWMA > loss {
		loss = hp.rxRawLossEWMA
	}
	congested := hp.congested
	capBps := hp.knownWireCapBps
	if capBps <= 0 {
		capBps = hp.effectiveTargetBps
	}
	srttMs := hp.lastSRTTMs
	if srttMs <= 0 {
		srttMs = hp.minSRTTMs
	}
	hp.mu.Unlock()
	if congested || loss < 0.02 || (capBps > 0 && capBps < 150.0*1_000_000.0/8.0) {
		return false, stripeReinjectStallAge
	}
	minAge := stripeReinjectStallAge
	if srttMs > 0 {
		if rttAge := time.Duration(srttMs)*2*time.Millisecond + 60*time.Millisecond; rttAge > minAge {
			minAge = rttAge
		}
	}
	return true, minAge
}

// SeedHostRXLoss initializes rxRawLossEWMA from recent persistent node memory
// when no live RX sample has been gathered yet.
func (p *PacedPacketConn) SeedHostRXLoss(addr net.Addr, lossRatio float64) {
	if addr == nil {
		return
	}
	if lossRatio < 0 {
		lossRatio = 0
	}
	if lossRatio > 0.80 {
		lossRatio = 0.80
	}
	now := time.Now()
	p.peersMu.Lock()
	hp := p.getHostLocked(addr, now)
	p.peersMu.Unlock()
	hp.mu.Lock()
	if !hp.rxLossHasSample.Load() {
		hp.rxRawLossEWMA = lossRatio
		hp.rxLossHasSample.Store(true)
	}
	hp.mu.Unlock()
}

// HostObservedLossPct returns the rounded pre-FEC downlink loss percentage (0..100)
// observed for addr, if enough packets have been sampled.
func (p *PacedPacketConn) HostObservedLossPct(addr net.Addr) (int, bool) {
	if addr == nil {
		return 0, false
	}
	p.peersMu.RLock()
	hp := p.hosts[hostKey(addr)]
	p.peersMu.RUnlock()
	if hp == nil || !hp.rxLossHasSample.Load() {
		return 0, false
	}
	hp.mu.Lock()
	loss := hp.rxRawLossEWMA
	hp.mu.Unlock()
	pct := int(loss*100 + 0.5)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}
