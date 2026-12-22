package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
)

var ErrPoolClosed = errors.New("tunnel client pool closed")

type DialFakeTCPFunc func(ctx context.Context) (*faketcp.ClientConn, error)

type poolSlot struct {
	mu       sync.Mutex
	fakeConn *faketcp.ClientConn
	paced    *PacedPacketConn
	kcpSess  *kcp.UDPSession
	smuxSess *smux.Session
}

func (s *poolSlot) isHealthyLocked() bool {
	if s.fakeConn == nil || s.smuxSess == nil {
		return false
	}
	select {
	case <-s.fakeConn.Done():
		return false
	default:
	}
	return !s.smuxSess.IsClosed()
}

func (s *poolSlot) closeLocked() {
	if s.smuxSess != nil {
		_ = s.smuxSess.Close()
		s.smuxSess = nil
	}
	if s.kcpSess != nil {
		_ = s.kcpSess.Close()
		s.kcpSess = nil
	}
	if s.fakeConn != nil {
		_ = s.fakeConn.Close()
		s.fakeConn = nil
	}
}

type warmStreamEntry struct {
	pipes     []net.Conn
	loadFns   []func() int
	sessions  []*smux.Session
	conns     []*faketcp.ClientConn
	createdAt time.Time
}

func (e warmStreamEntry) isValid(maxAge time.Duration) bool {
	if len(e.pipes) == 0 || time.Since(e.createdAt) >= maxAge {
		return false
	}
	for i := range e.pipes {
		if e.pipes[i] == nil || e.sessions[i] == nil || e.sessions[i].IsClosed() || e.conns[i] == nil {
			return false
		}
		select {
		case <-e.conns[i].Done():
			return false
		default:
		}
	}
	return true
}

func (e warmStreamEntry) closeAll() {
	for _, st := range e.pipes {
		if st != nil {
			_ = st.Close()
		}
	}
}

func (s *poolSlot) tryOpenExistingStream() (net.Conn, func() int, *smux.Session, *faketcp.ClientConn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isHealthyLocked() {
		return nil, nil, nil, nil, false
	}
	st, err := s.smuxSess.OpenStream()
	if err != nil {
		return nil, nil, nil, nil, false
	}
	var loadFn func() int
	if s.paced != nil && s.fakeConn != nil && s.fakeConn.RemoteAddr() != nil {
		paced := s.paced
		peerAddr := s.fakeConn.RemoteAddr().String()
		loadFn = func() int { return paced.InFlight(peerAddr) }
	}
	return st, loadFn, s.smuxSess, s.fakeConn, true
}

type ClientPool struct {
	dialFn           DialFakeTCPFunc
	cfg              *config.Config
	onReconnect      func()
	fecLogf          atomic.Pointer[func(string, ...any)]
	fecMemoryMu      sync.RWMutex
	fecMemory        *FECMemoryStore
	fecNegotiated    atomic.Bool // ensure initial FEC negotiation runs once per pool epoch
	hostPacers       *HostPacerTable
	stripeReinject   atomic.Bool
	curAutoStripe    atomic.Int32
	autoStripeMu     sync.Mutex
	lastStripeChange time.Time
	warmStreamCap    atomic.Bool
	warmCh           chan warmStreamEntry
	warmKick         chan struct{}
	warmerWG         sync.WaitGroup
	slots            []*poolSlot
	rr               atomic.Uint64

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

// autoStripeMax matches stripeMaxPipes (8). Slots are allocated lazily so idle
// endpoints keep only 1 active pipe until live loss / high-BDP metrics warrant scaling up.
const autoStripeMax = stripeMaxPipes

func NewClientPool(dialFn DialFakeTCPFunc, cfg *config.Config, onReconnect func()) (*ClientPool, error) {
	if dialFn == nil || cfg == nil {
		return nil, errors.New("dialFn and cfg are required")
	}
	n := cfg.ConnNum
	if int(cfg.StripeConns) > n {
		n = int(cfg.StripeConns)
	}
	if cfg.AutoStripeEnabled() && n < autoStripeMax {
		n = autoStripeMax
	}
	if n <= 0 {
		n = 1
	}
	slots := make([]*poolSlot, n)
	for i := range slots {
		slots[i] = &poolSlot{}
	}
	var fecMem *FECMemoryStore
	if cfg.KCP.AutoFECEnabled() && (cfg.ServerAddr != "" || cfg.KCP.FECMemoryPath != "") {
		fecMem = SharedFECMemoryStore(cfg.KCP.FECMemoryPath)
	}
	p := &ClientPool{
		dialFn:      dialFn,
		cfg:         cfg,
		onReconnect: onReconnect,
		fecMemory:   fecMem,
		hostPacers:  NewHostPacerTable(),
		warmCh:      make(chan warmStreamEntry, 2),
		warmKick:    make(chan struct{}, 1),
		slots:       slots,
		doneCh:      make(chan struct{}),
	}
	p.curAutoStripe.Store(1)
	p.warmerWG.Add(1)
	go p.warmerLoop()
	if cfg.KCP.AutoFECEnabled() {
		p.warmerWG.Add(1)
		go p.fecMemoryLoop()
	}
	return p, nil
}

func (p *ClientPool) dialSlotLocked(ctx context.Context, slot *poolSlot, isReconnect bool) error {
	slot.closeLocked()

	backoff := 200 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if p.isClosed() {
			return ErrPoolClosed
		}
		fakeConn, err := p.dialFn(ctx)
		if err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-p.doneCh:
				return ErrPoolClosed
			case <-time.After(backoff):
				if backoff < 2*time.Second {
					backoff *= 2
				}
				continue
			}
		}

		// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
		// Share a single per-host Brutal token bucket & Auto-FEC state across all slots in this pool.
		pktConn := WrapBrutalPacketConnShared(fakeConn, p.cfg.KCP, p.hostPacers)
		paced, _ := pktConn.(*PacedPacketConn)
		kcpSess, err := kcp.NewConn2(fakeConn.RemoteAddr(), nil, p.cfg.KCP.DataShards, p.cfg.KCP.ParityShards, pktConn)
		if err != nil {
			_ = fakeConn.Close()
			lastErr = err
			continue
		}
		ApplyKCPConfig(kcpSess, p.cfg.KCP)
		if paced != nil {
			if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
				paced.SetLogf(*fnPtr)
			}
			paced.RegisterKCPSession(fakeConn.RemoteAddr(), kcpSess)
			paced.AttachSessionOOB(fakeConn.RemoteAddr(), kcpSess)
		}

		smuxSess, err := smux.Client(kcpSess, NewSmuxConfig())
		if err != nil {
			if paced != nil {
				paced.UnregisterKCPSession(fakeConn.RemoteAddr(), kcpSess)
			}
			_ = kcpSess.Close()
			_ = fakeConn.Close()
			lastErr = err
			continue
		}

		slot.fakeConn = fakeConn
		slot.paced = paced
		slot.kcpSess = kcpSess
		slot.smuxSess = smuxSess

		// Negotiate min(server, client) Brutal bandwidth, max_bandwidth_mbps, and capabilities asynchronously (backwards-compatible).
		if p.cfg.KCP.BandwidthMbps > 0 || p.cfg.KCP.AutoTuneEnabled() {
			go negotiateClientBandwidth(smuxSess, p.cfg.KCP.BandwidthMbps, func(_ int, effUpMbps int) {
				if paced != nil && effUpMbps > 0 {
					paced.SetHostTargetMbps(fakeConn.RemoteAddr(), effUpMbps)
				}
			})
		}
		if p.cfg.KCP.MaxBandwidthMbps > 0 || p.cfg.KCP.AutoTuneEnabled() {
			go negotiateClientMaxBandwidth(smuxSess, p.cfg.KCP.MaxBandwidthMbps, func(effMaxMbps int) {
				if paced != nil && effMaxMbps > 0 {
					paced.SetHostMaxTargetMbps(fakeConn.RemoteAddr(), effMaxMbps)
				}
			})
		}
		caps := capWarmStream
		if p.cfg.StripeConns > 1 || p.cfg.AutoStripeEnabled() {
			caps |= capStripeReinject
		}
		if p.cfg.KCP.AutoFECEnabled() {
			caps |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ
		}
		remoteAddr := fakeConn.RemoteAddr()
		go func() {
			negotiateClientCapabilities(smuxSess, caps, func(agreed byte) {
				if agreed&capStripeReinject != 0 {
					p.stripeReinject.Store(true)
				}
				if paced != nil {
					paced.EnableSessionFECCaps(remoteAddr, kcpSess,
						agreed&capDynamicFEC != 0,
						agreed&capExtFEC != 0,
						agreed&capTailFEC != 0,
					)
				}
				if kcpSess != nil && agreed&capHARQ != 0 {
					kcpSess.SetHARQEnabled(true)
				}
				if agreed&capWarmStream != 0 {
					p.warmStreamCap.Store(true)
					p.kickWarm()
				}
			})
			if p.cfg.KCP.AutoFECEnabled() && paced != nil && p.fecNegotiated.CompareAndSwap(false, true) {
				memKey := p.fecMemoryKey(remoteAddr)
				memStore := p.getFECMemoryStore()
				now := time.Now()
				if lossRatio, hasLoss := memStore.ResolveInitialLoss(memKey, now); hasLoss {
					paced.SeedHostRXLoss(remoteAddr, lossRatio)
				}
				if bwMbps, minRTTMs, hasResume := memStore.ResolveResume(memKey, now); hasResume {
					go negotiateClientResume(smuxSess, bwMbps, minRTTMs)
				}
				downPct, upPct, hasMem := memStore.ResolveInitial(memKey, now, extMaxFECPct)
				negotiateClientFEC(smuxSess, true, hasMem, downPct, upPct, func(dynamic bool, effDown, effUp, maxPct int) {
					if dynamic {
						paced.EnableSessionFECCaps(remoteAddr, kcpSess, true, false, false)
					}
					appliedUp := paced.SetHostInitialFECPct(remoteAddr, effUp, hasMem)
					if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
						mode := "cold-start"
						if hasMem {
							mode = "memory"
						}
						(*fnPtr)("[auto-fec] node=%s negotiated (%s, dynamic=%v, max=%d%%, init down=%d%% up=%d%%)",
							memKey, mode, dynamic, maxPct, effDown, appliedUp)
					}
				})
			}
		}()

		// Tear down smux/KCP promptly if underlying Fake-TCP receives valid RST or closes.
		go func(fc *faketcp.ClientConn, pc *PacedPacketConn, ks *kcp.UDPSession, ss *smux.Session) {
			select {
			case <-fc.Done():
				_ = ss.Close()
				_ = ks.Close()
			case <-ss.CloseChan():
				_ = ks.Close()
				_ = fc.Close()
			case <-p.doneCh:
			}
			if pc != nil {
				pc.UnregisterKCPSession(fc.RemoteAddr(), ks)
			}
		}(fakeConn, paced, kcpSess, smuxSess)

		if isReconnect && p.onReconnect != nil {
			p.onReconnect()
		}
		return nil
	}
	return fmt.Errorf("dial tunnel slot failed: %w", lastErr)
}

func (p *ClientPool) openSlotStream(ctx context.Context, slot *poolSlot) (net.Conn, func() int, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if p.isClosed() {
		return nil, nil, ErrPoolClosed
	}

	makeLoadFn := func() func() int {
		if slot.paced != nil && slot.fakeConn != nil && slot.fakeConn.RemoteAddr() != nil {
			paced := slot.paced
			peerAddr := slot.fakeConn.RemoteAddr().String()
			return func() int { return paced.InFlight(peerAddr) }
		}
		return nil
	}

	if slot.isHealthyLocked() {
		if st, err := slot.smuxSess.OpenStream(); err == nil {
			return st, makeLoadFn(), nil
		}
		// Session just died; fall through to reconnect.
		if err := p.dialSlotLocked(ctx, slot, true); err != nil {
			return nil, nil, err
		}
		st, err := slot.smuxSess.OpenStream()
		return st, makeLoadFn(), err
	}

	wasPreviouslyDialed := slot.fakeConn != nil || slot.smuxSess != nil
	if err := p.dialSlotLocked(ctx, slot, wasPreviouslyDialed); err != nil {
		return nil, nil, err
	}
	st, err := slot.smuxSess.OpenStream()
	return st, makeLoadFn(), err
}

const warmStreamMaxAge = 25 * time.Second

func (p *ClientPool) kickWarm() {
	if !p.warmStreamCap.Load() || p.isClosed() {
		return
	}
	select {
	case p.warmKick <- struct{}{}:
	default:
	}
}

func warmPipe(st net.Conn) bool {
	_ = st.SetDeadline(time.Now().Add(3 * time.Second))
	var req [1]byte
	req[0] = WarmStreamMagic
	if _, err := st.Write(req[:]); err != nil {
		return false
	}
	var ack [1]byte
	if n, err := st.Read(ack[:]); err != nil || n != 1 || ack[0] != 0x00 {
		return false
	}
	_ = st.SetDeadline(time.Time{})
	return true
}

func (p *ClientPool) warmerLoop() {
	defer p.warmerWG.Done()
	for {
		select {
		case <-p.doneCh:
			return
		case <-p.warmKick:
		}
		if !p.warmStreamCap.Load() || p.isClosed() {
			continue
		}
		for len(p.warmCh) < cap(p.warmCh) && !p.isClosed() {
			entry, ok := p.buildWarmEntry()
			if !ok {
				break
			}
			select {
			case p.warmCh <- entry:
			case <-p.doneCh:
				entry.closeAll()
				return
			default:
				entry.closeAll()
			}
		}
	}
}

func (p *ClientPool) activeStripeConns() int {
	if !p.cfg.AutoStripeEnabled() {
		n := int(p.cfg.StripeConns)
		if n > len(p.slots) {
			n = len(p.slots)
		}
		if n > stripeMaxPipes {
			n = stripeMaxPipes
		}
		return n
	}
	m := p.hostPacers.AutoStripeMetrics(p.cfg.ServerAddr)
	loss := m.RawLoss
	if m.TxLoss > loss {
		loss = m.TxLoss
	}
	capMbps := m.WireCapMbps
	srttMs := m.SRTTMs
	cur := int(p.curAutoStripe.Load())
	if cur < 1 {
		cur = 1
	}
	want := 1
	switch {
	case !m.HasSample || m.Congested || m.Interactive || (capMbps > 0 && capMbps < 80):
		want = 1
	case (loss >= 0.18 || (cur >= 8 && loss >= 0.13)) && capMbps >= 600:
		want = 8
	case (loss >= 0.14 || (cur >= 6 && loss >= 0.10)) && capMbps >= 450:
		want = 6
	case ((loss >= 0.10 || (cur >= 4 && loss >= 0.07)) && capMbps >= 300) ||
		((loss >= 0.03 || (cur >= 4 && loss >= 0.02)) && capMbps >= 400 && srttMs >= 100):
		want = 4
	case (loss >= 0.06 && (capMbps == 0 || capMbps >= 150)) ||
		(loss >= 0.045 && capMbps >= 300) ||
		(loss >= 0.015 && capMbps >= 300 && srttMs >= 100) ||
		((loss >= 0.003 || (cur >= 3 && loss >= 0.001)) && capMbps >= 400 && srttMs >= 100):
		want = 3
	case loss >= 0.045:
		if cur >= 3 && loss >= 0.055 && (capMbps == 0 || capMbps >= 120) {
			want = 3
		} else {
			want = 2
		}
	case loss >= 0.025 && cur >= 2:
		want = 2
	default:
		want = 1
	}
	if want > len(p.slots) {
		want = len(p.slots)
	}
	if want > autoStripeMax {
		want = autoStripeMax
	}
	if want != cur {
		now := time.Now()
		p.autoStripeMu.Lock()
		cur = int(p.curAutoStripe.Load())
		if want != cur {
			if want < cur && !m.Congested && !p.lastStripeChange.IsZero() && now.Sub(p.lastStripeChange) < 15*time.Second {
				want = cur
			} else {
				p.curAutoStripe.Store(int32(want))
				p.lastStripeChange = now
				if fnPtr := p.fecLogf.Load(); fnPtr != nil && *fnPtr != nil {
					(*fnPtr)("[auto-stripe] node=%s pipes=%d->%d (loss=%.1f%%, cap=%.0f Mbps, congested=%v)",
						p.cfg.ServerAddr, cur, want, loss*100, capMbps, m.Congested)
				}
			}
		}
		p.autoStripeMu.Unlock()
	}
	return want
}

func (p *ClientPool) makeReinjectPolicy(slot *poolSlot) func() (bool, time.Duration) {
	return func() (bool, time.Duration) {
		slot.mu.Lock()
		paced := slot.paced
		var addr net.Addr
		if slot.fakeConn != nil {
			addr = slot.fakeConn.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || addr == nil {
			return false, stripeReinjectStallAge
		}
		return paced.ReinjectPolicy(addr)
	}
}

func (p *ClientPool) singleSlotLimit() int {
	if p.cfg.AutoStripeEnabled() {
		n := p.cfg.ConnNum
		if n < 1 {
			n = 1
		}
		if n > len(p.slots) {
			n = len(p.slots)
		}
		return n
	}
	return len(p.slots)
}

func (p *ClientPool) buildWarmEntry() (warmStreamEntry, bool) {
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		poolLen := p.singleSlotLimit()
		baseIdx := int(p.rr.Add(1)-1) % poolLen
		for step := 0; step < poolLen; step++ {
			slot := p.slots[(baseIdx+step)%poolLen]
			st, loadFn, ss, fc, ok := slot.tryOpenExistingStream()
			if !ok {
				continue
			}
			if !warmPipe(st) {
				_ = st.Close()
				return warmStreamEntry{}, false
			}
			return warmStreamEntry{
				pipes:     []net.Conn{st},
				loadFns:   []func() int{loadFn},
				sessions:  []*smux.Session{ss},
				conns:     []*faketcp.ClientConn{fc},
				createdAt: time.Now(),
			}, true
		}
		return warmStreamEntry{}, false
	}

	if stripeN > len(p.slots) {
		stripeN = len(p.slots)
	}
	if stripeN > stripeMaxPipes {
		stripeN = stripeMaxPipes
	}

	baseIdx := 0
	if !p.cfg.AutoStripeEnabled() {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	entry := warmStreamEntry{
		pipes:     make([]net.Conn, stripeN),
		loadFns:   make([]func() int, stripeN),
		sessions:  make([]*smux.Session, stripeN),
		conns:     make([]*faketcp.ClientConn, stripeN),
		createdAt: time.Now(),
	}
	for i := 0; i < stripeN; i++ {
		slot := p.slots[(baseIdx+i)%len(p.slots)]
		st, loadFn, ss, fc, ok := slot.tryOpenExistingStream()
		if !ok {
			entry.closeAll()
			return warmStreamEntry{}, false
		}
		entry.pipes[i] = st
		entry.loadFns[i] = loadFn
		entry.sessions[i] = ss
		entry.conns[i] = fc
	}

	var warmErr atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < stripeN; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if !warmPipe(entry.pipes[idx]) {
				warmErr.Store(true)
			}
		}(i)
	}
	wg.Wait()
	if warmErr.Load() || p.isClosed() {
		entry.closeAll()
		return warmStreamEntry{}, false
	}
	return entry, true
}

func (p *ClientPool) popWarmStream(wantCount int) (net.Conn, bool) {
	if !p.warmStreamCap.Load() {
		return nil, false
	}
	for {
		var entry warmStreamEntry
		select {
		case entry = <-p.warmCh:
		default:
			return nil, false
		}
		if len(entry.pipes) != wantCount || !entry.isValid(warmStreamMaxAge) {
			entry.closeAll()
			continue
		}
		p.kickWarm()
		if wantCount < 2 {
			return entry.pipes[0], true
		}
		flowID := randomFlowID()
		var hdrErr atomic.Bool
		var wg sync.WaitGroup
		for i := 0; i < wantCount; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if err := writeStripePipeHeader(entry.pipes[idx], flowID, uint8(wantCount), uint8(idx)); err != nil {
					hdrErr.Store(true)
				}
			}(i)
		}
		wg.Wait()
		if hdrErr.Load() {
			entry.closeAll()
			return nil, false
		}
		sc := NewStripedConnWithLoad(entry.pipes, entry.loadFns)
		if p.stripeReinject.Load() {
			sc.SetReinjectPolicy(p.makeReinjectPolicy(p.slots[0]))
			sc.SetReinject(true)
		}
		return sc, true
	}
}

// OpenStream opens a multiplexed smux stream, dialing or reconnecting Fake-TCP+KCP slot(s) as needed.
// When stripe_conns is "auto" (0) or >= 2, it dynamically or explicitly bonds N parallel pipes across
// distinct KCP sessions into a transparently ordered *StripedConn.
func (p *ClientPool) OpenStream(ctx context.Context) (net.Conn, error) {
	if p.isClosed() {
		return nil, ErrPoolClosed
	}
	stripeN := p.activeStripeConns()
	if stripeN < 2 || len(p.slots) < 2 {
		if st, ok := p.popWarmStream(1); ok {
			return st, nil
		}
		poolLen := p.singleSlotLimit()
		idx := int(p.rr.Add(1)-1) % poolLen
		st, _, err := p.openSlotStream(ctx, p.slots[idx])
		if err == nil {
			p.kickWarm()
		}
		return st, err
	}
	if stripeN > len(p.slots) {
		stripeN = len(p.slots)
	}
	if stripeN > stripeMaxPipes {
		stripeN = stripeMaxPipes
	}
	if st, ok := p.popWarmStream(stripeN); ok {
		return st, nil
	}

	baseIdx := 0
	if !p.cfg.AutoStripeEnabled() {
		baseIdx = int(p.rr.Add(1)-1) % len(p.slots)
	}
	flowID := randomFlowID()
	pipes := make([]net.Conn, stripeN)
	loadFns := make([]func() int, stripeN)
	errs := make([]error, stripeN)

	var wg sync.WaitGroup
	for i := 0; i < stripeN; i++ {
		wg.Add(1)
		go func(pipeIdx int) {
			defer wg.Done()
			slot := p.slots[(baseIdx+pipeIdx)%len(p.slots)]
			st, loadFn, err := p.openSlotStream(ctx, slot)
			if err != nil {
				errs[pipeIdx] = err
				return
			}
			if err := writeStripePipeHeader(st, flowID, uint8(stripeN), uint8(pipeIdx)); err != nil {
				_ = st.Close()
				errs[pipeIdx] = err
				return
			}
			pipes[pipeIdx] = st
			loadFns[pipeIdx] = loadFn
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			for _, st := range pipes {
				if st != nil {
					_ = st.Close()
				}
			}
			return nil, err
		}
	}
	sc := NewStripedConnWithLoad(pipes, loadFns)
	if p.stripeReinject.Load() {
		sc.SetReinjectPolicy(p.makeReinjectPolicy(p.slots[baseIdx]))
		sc.SetReinject(true)
	}
	p.kickWarm()
	return sc, nil
}

func (p *ClientPool) isClosed() bool {
	p.closeMu.Lock()
	c := p.closed
	p.closeMu.Unlock()
	return c
}

// SetFECLogger attaches an optional logger for adaptive FEC state transitions across all pool slots.
func (p *ClientPool) SetFECLogger(fn func(string, ...any)) {
	if fn == nil {
		p.fecLogf.Store(nil)
	} else {
		p.fecLogf.Store(&fn)
	}
	for _, slot := range p.slots {
		slot.mu.Lock()
		if slot.paced != nil {
			slot.paced.SetLogf(fn)
		}
		slot.mu.Unlock()
	}
}

// SetFECMemoryStore overrides the per-node FEC memory store used by this ClientPool.
func (p *ClientPool) SetFECMemoryStore(store *FECMemoryStore) {
	p.fecMemoryMu.Lock()
	p.fecMemory = store
	p.fecMemoryMu.Unlock()
}

func (p *ClientPool) getFECMemoryStore() *FECMemoryStore {
	p.fecMemoryMu.RLock()
	st := p.fecMemory
	p.fecMemoryMu.RUnlock()
	return st
}

func (p *ClientPool) fecMemoryKey(remoteAddr net.Addr) string {
	if p.cfg.ServerAddr != "" {
		return p.cfg.ServerAddr
	}
	if remoteAddr != nil {
		return remoteAddr.String()
	}
	return ""
}

// FlushFECMemory records the current observed uplink/downlink FEC percentages into
// the client's persistent memory store and atomically saves it to disk.
func (p *ClientPool) FlushFECMemory() error {
	store := p.getFECMemoryStore()
	if store == nil {
		return nil
	}
	now := time.Now()
	for _, slot := range p.slots {
		slot.mu.Lock()
		paced := slot.paced
		var remoteAddr net.Addr
		if slot.fakeConn != nil {
			remoteAddr = slot.fakeConn.RemoteAddr()
		}
		slot.mu.Unlock()
		if paced == nil || remoteAddr == nil {
			continue
		}
		upPct, downPct, hasUp, hasDown := paced.HostFECMemorySample(remoteAddr)
		key := p.fecMemoryKey(remoteAddr)
		if hasUp || hasDown {
			store.Update(key, downPct, upPct, hasDown, hasUp, now)
		}
		if lossPct, hasLoss := paced.HostObservedLossPct(remoteAddr); hasLoss {
			store.UpdateLoss(key, lossPct, now)
		}
		if bwMbps, minRTTMs, hasResume := paced.HostObservedPathResume(remoteAddr); hasResume {
			store.UpdatePathResume(key, bwMbps, minRTTMs, now)
		}
		if hasUp || hasDown {
			break
		}
	}
	return store.Save()
}

func (p *ClientPool) fecMemoryLoop() {
	defer p.warmerWG.Done()
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-p.doneCh:
			return
		case <-ticker.C:
			_ = p.FlushFECMemory()
		}
	}
}

func (p *ClientPool) Close() error {
	_ = p.FlushFECMemory()
	p.closeMu.Lock()
	if p.closed {
		p.closeMu.Unlock()
		return nil
	}
	p.closed = true
	close(p.doneCh)
	p.closeMu.Unlock()

	for _, slot := range p.slots {
		slot.mu.Lock()
		slot.closeLocked()
		slot.mu.Unlock()
	}
	p.warmerWG.Wait()
	for {
		select {
		case entry := <-p.warmCh:
			entry.closeAll()
		default:
			return nil
		}
	}
}
