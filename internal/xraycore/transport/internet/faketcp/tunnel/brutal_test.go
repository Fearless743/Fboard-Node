package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

type stubPacketConn struct {
	written int
}

func (s *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, nil }
func (s *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.written += len(p)
	return len(p), nil
}
func (s *stubPacketConn) Close() error                       { return nil }
func (s *stubPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (s *stubPacketConn) SetDeadline(t time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func makeKCPPkt(fec bool, cmd byte, sn uint32, payloadLen int) []byte {
	off := 0
	if fec {
		off = 8 // 4B seqid + 2B typeData + 2B length
	}
	pkt := make([]byte, off+kcpMinHeader+payloadLen)
	if fec {
		binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
		binary.LittleEndian.PutUint16(pkt[6:8], uint16(kcpMinHeader+payloadLen+2))
	}
	pkt[off+4] = cmd
	binary.LittleEndian.PutUint32(pkt[off+12:off+16], sn)
	return pkt
}

func TestBrutalPacerACKBypassAndFECLossCompensation(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 10, // 1.25 MB/s goodput target
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 16,
	}
	wrapped := WrapBrutalPacketConn(stub, cfg)
	pacer, ok := wrapped.(*PacedPacketConn)
	if !ok {
		t.Fatalf("expected *PacedPacketConn, got %T", wrapped)
	}
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40443}

	// 1. Verify FEC data packet + ACK classification
	ackPkt := makeKCPPkt(true, 82, 10, 0)
	isACK, isPush, _, _, _, _, _, _ := pacer.inspectOutgoing(ackPkt)
	if !isACK || isPush {
		t.Fatalf("expected ACK packet to bypass pacing: isACK=%v isPush=%v", isACK, isPush)
	}
	dataPkt := makeKCPPkt(true, kcpCmdPush, 42, 1200)
	isACK, isPush, sn, _, _, _, _, _ := pacer.inspectOutgoing(dataPkt)
	if isACK || !isPush || sn != 42 {
		t.Fatalf("expected PUSH sn=42: isACK=%v isPush=%v sn=%d", isACK, isPush, sn)
	}

	// 2. ACKs must bypass pacing immediately even in bursts
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		if _, err := pacer.WriteTo(ackPkt, peer); err != nil {
			t.Fatalf("WriteTo ACK: %v", err)
		}
	}
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("ACK burst should not be paced; took %v", time.Since(t0))
	}

	// 3. Simulate 25% retransmissions across >250ms window and verify Brutal wire rate increases
	pp := pacer.getPeer(peer)
	hp := pp.host
	hp.mu.Lock()
	baseWire := hp.wireBps
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 24; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
		if i%3 == 0 {
			// Retransmit an older sn
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i-1, 64), peer)
		}
	}

	st := pacer.Stats()
	if st.BypassedACKs != 200 {
		t.Errorf("got BypassedACKs=%d, want 200", st.BypassedACKs)
	}
	if st.LossRatio <= 0.01 {
		t.Errorf("expected positive LossRatio after retransmits, got %.4f", st.LossRatio)
	}
	hp.mu.Lock()
	curWire := hp.wireBps
	hp.mu.Unlock()
	if curWire <= baseWire {
		t.Errorf("expected Brutal compensated wireBps (%.0f) > baseWire (%.0f)", curWire, baseWire)
	}

	// 4. Verify sibling striped sessions from the same client IP share one hostPacer & KCPBucket
	//    while maintaining independent per-session maxSN tracking.
	peer2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40444}
	pp2 := pacer.getPeer(peer2)
	if pp2.host != pp.host {
		t.Fatalf("expected sibling ports on same IP to share hostPacer")
	}
	if pacer.KCPBucket(peer) != pacer.KCPBucket(peer2) {
		t.Fatalf("expected sibling ports on same IP to share KCPBucket")
	}
	if pp2 == pp {
		t.Fatalf("expected distinct peerSession per remote port")
	}
}

func TestBrutalOverloadSelfProtectionAndRecovery(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 50001}
	pp := pacer.getPeer(peer)
	hp := pp.host
	// Seed a low delivery EWMA (~100 Mbps = 12.5 MB/s) vs 200 Mbps target so wireBps > 1.4*delivery.
	hp.mu.Lock()
	hp.deliveryEWMA = 12.5 * 1024 * 1024
	hp.mu.Unlock()

	sn := uint32(1)
	pushWindow := func(newPkts, retransPkts int) {
		for i := 0; i < newPkts; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		for i := 0; i < retransPkts-1; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		}
		// Advance window past 250ms just before the final packet of the batch closes the window.
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		if retransPkts > 0 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		} else {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
	}

	// 1. Normal 40% evening-peak loss must NOT trigger overload backoff.
	for w := 0; w < 4; w++ {
		pushWindow(18, 12) // 40% loss
	}
	if eff := pacer.Stats().EffectiveTargetMbps; eff < 199.0 {
		t.Fatalf("normal 40%% loss should not back off: EffectiveTargetMbps=%.1f", eff)
	}

	// 2. Sustained ~65% policer collapse across 3 windows MUST step down EffectiveTargetMbps.
	for w := 0; w < 3; w++ {
		pushWindow(10, 20) // 66.7% loss
	}
	steppedDown := pacer.Stats().EffectiveTargetMbps
	if steppedDown >= 195.0 {
		t.Fatalf("expected overload self-protection backoff below 195 Mbps, got %.1f Mbps", steppedDown)
	}

	// 3. Clean recovery (<32% loss) across 4 windows MUST ramp EffectiveTargetMbps back up.
	for w := 0; w < 4; w++ {
		pushWindow(24, 2) // 7.7% loss
	}
	recovered := pacer.Stats().EffectiveTargetMbps
	if recovered <= steppedDown {
		t.Fatalf("expected recovery ramp above %.1f Mbps, got %.1f Mbps", steppedDown, recovered)
	}
}

func TestBandwidthNegotiationMinServerClient(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: bw-neg-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.BandwidthMbps = 300

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	cliCfg, err := config.Parse([]byte("psk: bw-neg-psk\nserver_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.KCP.Mode = "brutal"
	cliCfg.KCP.BandwidthMbps = 120 // lower than server's 300 -> server must negotiate down to 120!

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cliCfg.PSK),
			Cipher:           cliCfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait briefly for async 0x03 control negotiation to complete.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eff := srv.paced.Stats().EffectiveTargetMbps
		if eff > 119.0 && eff < 121.0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected server EffectiveTargetMbps negotiated to 120 Mbps, got %.1f Mbps", srv.paced.Stats().EffectiveTargetMbps)
}

func makeFECParityPkt(seqid uint32, size int) []byte {
	pkt := make([]byte, size)
	binary.LittleEndian.PutUint32(pkt[0:4], seqid)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeParity)
	return pkt
}

func TestAutoFECParityPruningAndHysteresis(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecDownWarmup = 30 * time.Millisecond
	pacer.fecDownStep = 10 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40443}
	ps := pacer.getPeer(peer)
	hp := ps.host

	// 1. Starts at full configured FEC (30% for 10/3).
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("initial activeFECPct=%d, want 30", got)
	}

	// 2. Verify fractional dithering accuracy across 100 FEC groups at 27% and 1% FEC.
	emitted27, emitted1 := 0, 0
	for g := uint32(0); g < 100; g++ {
		for pIdx := 0; pIdx < 3; pIdx++ {
			if pacer.shouldEmitParity(g, pIdx, 27) {
				emitted27++
			}
			if pacer.shouldEmitParity(g, pIdx, 1) {
				emitted1++
			}
		}
	}
	if emitted27 != 270 {
		t.Fatalf("27%% FEC across 100 groups of 10 data shards emitted %d parity shards, want 270", emitted27)
	}
	if emitted1 != 10 {
		t.Fatalf("1%% FEC across 100 groups of 10 data shards emitted %d parity shards, want 10", emitted1)
	}

	// 3. During warm-up hold, activeFECPct stays locked at 30%; after warm-up, steps down 1% per fecDownStep.
	sn := uint32(1)
	sendCleanWindow := func() {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	sendCleanWindow() // starts warm-up timer
	sendCleanWindow() // still inside 30ms warm-up
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("should stay at 30%% during warm-up, got %d%%", got)
	}
	// Complete warm-up + step down all 30 percentage points -> 0%.
	hp.mu.Lock()
	hp.fecDownSince = time.Now().Add(-40 * time.Millisecond)
	hp.mu.Unlock()
	sendCleanWindow() // marks warmupDone=true
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("warmup boundary should stay 30%% before first step, got %d%%", got)
	}
	for expected := 29; expected >= 0; expected-- {
		hp.mu.Lock()
		hp.fecDownSince = time.Now().Add(-15 * time.Millisecond)
		hp.mu.Unlock()
		sendCleanWindow()
		if got := int(hp.activeFECPct.Load()); got != expected {
			t.Fatalf("step-down activeFECPct=%d%%, want %d%%", got, expected)
		}
	}

	// 4. With activeFECPct == 0, all 3 parity shards (seqid 10, 11, 12 in shardSize=13) must be pruned!
	beforeBytes := stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(10+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity %d: %v", pIdx, err)
		}
	}
	if stub.written != beforeBytes {
		t.Fatalf("expected 0 parity bytes written when activeFECPct=0, wrote %d", stub.written-beforeBytes)
	}
	if st := pacer.Stats(); st.PrunedFECPackets != 3 || st.ActiveFECPct != 0 || st.ActiveParityShards != 0 {
		t.Fatalf("unexpected stats after pruning: pruned=%d activePct=%d activeParity=%d", st.PrunedFECPackets, st.ActiveFECPct, st.ActiveParityShards)
	}

	// Verify wire rate dropped to ~1.08x (fecFactor=1.00) instead of ~1.404x (fecFactor=1.30).
	if wireMbps := pacer.Stats().WireMbps; wireMbps > 115.0 {
		t.Fatalf("expected wireMbps ~108 Mbps at 0%% FEC, got %.1f Mbps", wireMbps)
	}

	// 5. Sudden heavy loss spike (>=14%): send 8 new + 8 retransmits (50% loss) -> instant jump to 30%!
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	for i := 0; i < 8; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
	}
	for i := 0; i < 8; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer) // retransmits -> 50% loss
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected instant scale-up to activeFECPct=30%% on 50%% loss spike, got %d%%", got)
	}
	beforeBytes = stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, _ = pacer.WriteTo(makeFECParityPkt(23+pIdx, 1200), peer)
	}
	if stub.written-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after scale-up, wrote %d bytes", stub.written-beforeBytes)
	}

	// 6. Verify auto_fec: false disables pruning completely.
	disable := false
	stub2 := &stubPacketConn{}
	cfgStatic := cfg
	cfgStatic.AutoFEC = &disable
	pacerStatic := WrapBrutalPacketConn(stub2, cfgStatic).(*PacedPacketConn)
	defer pacerStatic.Close()
	pacerStatic.fecDownWarmup = 0
	pacerStatic.fecDownStep = time.Millisecond
	hp2 := pacerStatic.getPeer(peer).host
	for w := 0; w < 4; w++ {
		hp2.mu.Lock()
		hp2.winStart = time.Now().Add(-300 * time.Millisecond)
		hp2.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		hp2.mu.Unlock()
		for i := 0; i < 20; i++ {
			_, _ = pacerStatic.WriteTo(makeKCPPkt(true, kcpCmdPush, uint32(w*20+i+1), 200), peer)
		}
	}
	if got := hp2.activeFECPct.Load(); got != 30 {
		t.Fatalf("auto_fec=false should keep activeFECPct=30%%, got %d%%", got)
	}
	before2 := stub2.written
	_, _ = pacerStatic.WriteTo(makeFECParityPkt(10, 1200), peer)
	if stub2.written-before2 != 1200 || pacerStatic.Stats().PrunedFECPackets != 0 {
		t.Fatalf("auto_fec=false must never prune parity packets")
	}
}

// pinPacerFEC freezes autonomous FEC transitions on every host of pacer at pct
// (or clears the pin when pct < 0). Tests use it to exercise a specific FEC tier
// deterministically regardless of scheduler-induced transient retransmissions.
func pinPacerFEC(t *testing.T, pacer *PacedPacketConn, pct int) {
	t.Helper()
	pacer.peersMu.RLock()
	hosts := make([]*hostPacer, 0, len(pacer.hosts))
	for _, hp := range pacer.hosts {
		hosts = append(hosts, hp)
	}
	pacer.peersMu.RUnlock()
	if len(hosts) == 0 {
		t.Fatal("pinPacerFEC: no host pacer registered")
	}
	for _, hp := range hosts {
		hp.mu.Lock()
		hp.fecPinPct = pct
		if pct >= 0 {
			pacer.setActiveFECLocked(hp, pct)
			hp.fecUpStreak = 0
			hp.fecExtUpStreak = 0
			hp.fecExtDownStreak = 0
			hp.fecProbeActive = false
			hp.fecFloorPct = 0
			hp.fecFloorUntil = time.Time{}
		}
		hp.mu.Unlock()
	}
}

func TestAutoFECEndToEndKCPCompat(t *testing.T) {
	// Verify that pruning parity shards down to 0 (10/0) and 1 (10/1) on the sender
	// remains 100% compatible with standard kcp-go FEC 10/3 receiver without triggering
	// any decoder mismatch or data corruption.
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.0.2.10"),
		LocalMAC:      [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x10},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte("psk: autofec-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvCfg.KCP.Mode = "brutal"
	srvCfg.KCP.DataShards = 10
	srvCfg.KCP.ParityShards = 3
	srvCfg.KCP.BandwidthMbps = 200

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(srvCfg.PSK),
		Cipher:         srvCfg.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// Force server sender to 0% FEC immediately to verify kcp-go FEC 10/3 decoder compatibility!
	srv.paced.fecDownWarmup = 0
	srv.paced.fecDownStep = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	cliCfg, err := config.Parse([]byte("psk: autofec-psk\nserver_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse client: %v", err)
	}
	cliCfg.KCP.Mode = "brutal"
	cliCfg.KCP.DataShards = 10
	cliCfg.KCP.ParityShards = 3
	cliCfg.KCP.BandwidthMbps = 200

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cliCfg.PSK),
			Cipher:           cliCfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Exchange 4-byte ping first so server's AcceptKCP + hostPacer is guaranteed initialized.
	if _, err := st.Write([]byte("PING")); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	var pong [4]byte
	if _, err := io.ReadFull(st, pong[:]); err != nil {
		t.Fatalf("pong read: %v", err)
	}

	// Force server's activeFECPct to 0 (zero-compute parity skip or pacer pruning while
	// keeping FEC 10/3 framing) and transfer 256 KiB round-trip to verify lossless decoding!
	pinPacerFEC(t, srv.paced, 0)

	payload := bytes.Repeat([]byte("AUTO-FEC-ZERO-PARITY-ROUNDTRIP-"), 8192) // ~256 KiB
	go func() { _, _ = st.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("io.ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip payload mismatch under pruned FEC")
	}
	if st := srv.paced.Stats(); st.ActiveFECPct != 0 || st.ActiveParityShards != 0 {
		t.Errorf("expected server to stay at 0%% FEC (0 parity shards), got stats=%+v", st)
	}
}

func TestPeerSteadyLossResetsOnSessionRestartAndIdle(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 64,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecIdleReset = 50 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 42), Port: 40443}
	hp := pacer.getPeer(peer).host

	// Simulate an old client session with 3.1% steady loss at rxExp=5000.
	now := time.Now()
	hp.mu.Lock()
	hp.extFEC.Store(true)
	hp.peerRawLoss = 0.031
	hp.peerRawLossValid = true
	hp.peerRawExp = 5000
	hp.peerRawLost = 155
	hp.peerRawLastAt = now.Add(-10 * time.Second) // stale!
	hp.peerSteadyInit = true
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.031
	hp.peerSteadyExp = 5000
	hp.peerSteadyLost = 155
	hp.winNew = 128
	hp.activeFECPct.Store(0)
	// Stale OOB report (>5s) must NOT escalate 0% -> 10%.
	chg := pacer.updateAutoFECLocked(hp, now, 0.0, true, false, true)
	if chg.newPct != 0 || hp.activeFECPct.Load() != 0 {
		hp.mu.Unlock()
		t.Fatalf("stale OOB loss should not escalate FEC: chg=%+v pct=%d", chg, hp.activeFECPct.Load())
	}

	// Idle reset clears stale peer raw/steady loss state completely.
	hp.lastFlowAt = now.Add(-100 * time.Millisecond)
	pacer.resetIdleFECLocked(hp, now)
	if hp.peerRawLossValid || hp.peerSteadyInit || hp.peerSteadyHasSample || hp.peerSteadyLoss != 0 {
		hp.mu.Unlock()
		t.Fatalf("resetIdleFECLocked did not clear peer raw/steady state: valid=%v init=%v has=%v loss=%v",
			hp.peerRawLossValid, hp.peerSteadyInit, hp.peerSteadyHasSample, hp.peerSteadyLoss)
	}

	// ext-down must step down smoothly (at most 15% per confirmed cycle).
	hp.activeFECPct.Store(80)
	hp.peerRawLoss = 0.02
	hp.peerRawLossValid = true
	hp.peerRawLastAt = now
	hp.peerSteadyInit = true
	hp.peerSteadyHasSample = true
	hp.peerSteadyLoss = 0.02 // wantPct ~ 10%
	hp.winNew = 128
	var lastChg fecChange
	for i := 0; i < 3; i++ {
		lastChg = pacer.updateAutoFECLocked(hp, now, 0.02, true, false, true)
	}
	if lastChg.reason != "ext-down" || lastChg.newPct != 65 {
		hp.mu.Unlock()
		t.Fatalf("expected ext-down smooth step 80->65, got chg=%+v", lastChg)
	}
	hp.mu.Unlock()
}

func TestFECMemoryCapsInitialSeedAndIgnoresStallResume(t *testing.T) {
	st := OpenFECMemoryStore(t.TempDir() + "/fec.json")
	now := time.Now()
	st.Update("203.0.113.99:40443", 95, 85, true, true, now)
	d, u, ok := st.ResolveInitial("203.0.113.99:40443", now.Add(time.Minute), 95)
	if !ok || d != fecMemMaxInitPct || u != fecMemMaxInitPct {
		t.Fatalf("ResolveInitial should cap init FEC to %d%%, got (%d, %d, %v)", fecMemMaxInitPct, d, u, ok)
	}
	// Heavy-loss stall bandwidth (<30 Mbps at >=50% loss) must not poison DownBWMbps.
	st.UpdateLoss("203.0.113.99:40443", 55, now)
	st.UpdatePathResume("203.0.113.99:40443", 14, 45, now)
	if got, _, ok := st.ResolveResume("203.0.113.99:40443", now.Add(time.Minute)); ok || got != 0 {
		t.Fatalf("stall down_bw_mbps should not be persisted under >=50%% loss, got (%d, %v)", got, ok)
	}
}

func TestAutoFECIdleRestoreAndSparseProtection(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	pacer.fecDownWarmup = 0
	pacer.fecDownStep = 5 * time.Millisecond
	pacer.fecIdleReset = 120 * time.Millisecond

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 40443}
	hp := pacer.getPeer(peer).host

	// 1. Starts at configured 10/3 (30%).
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("initial activeFECPct=%d, want 30", got)
	}

	sn := uint32(1)
	// 2. Sparse traffic (>1s window with 16 packets, and <16 packets over >1s) must NEVER scale down.
	for w := 0; w < 3; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-1500 * time.Millisecond)
		hp.fecDownSince = time.Now().Add(-50 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 128), peer)
			sn++
		}
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("sparse window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}
	// Very sparse smux-like keepalives (<16 pkt/s) must also stay at 30%.
	for w := 0; w < 3; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-1500 * time.Millisecond)
		hp.mu.Unlock()
		for i := 0; i < 4; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 16), peer)
			sn++
		}
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("keepalive-only window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}

	// 3. Continuous traffic WITH mild loss (~6.25%, 1 retransmit in 16) must NOT scale down from 30%.
	for w := 0; w < 3; w++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer) // 1 retransmit early in window
		for i := 0; i < 13; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.fecDownSince = time.Now().Add(-50 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		if got := hp.activeFECPct.Load(); got != 30 {
			t.Fatalf("mild loss window %d unexpectedly scaled down activeFECPct=%d%%, want 30%%", w, got)
		}
	}

	// 4. Continuous clean traffic (0% loss, <=1s windows) smoothly steps down 30% -> 0%.
	for w := 0; w < 40; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.fecDownSince.IsZero() {
			hp.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		}
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	if got := hp.activeFECPct.Load(); got != 0 {
		t.Fatalf("expected continuous clean traffic to scale down to 0%%, got %d%%", got)
	}

	// 5. Sustained mild loss (~6.25%) from 0% must scale UP quickly to configured max (30%), never exceeding 30%.
	for w := 0; w < 8; w++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 200), peer)
		for i := 0; i < 13; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
		sn++
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected sustained mild loss to scale up to configured max 30%%, got %d%%", got)
	}

	// Scale back down to 0% via continuous clean traffic.
	for w := 0; w < 42; w++ {
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.fecDownSince.IsZero() {
			hp.fecDownSince = time.Now().Add(-10 * time.Millisecond)
		}
		hp.mu.Unlock()
		for i := 0; i < 16; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 200), peer)
			sn++
		}
	}
	if got := hp.activeFECPct.Load(); got != 0 {
		t.Fatalf("expected activeFECPct=0%% before idle test, got %d%%", got)
	}

	// 6. Idle period >= fecIdleReset (even with periodic smux keepalives) MUST restore activeFECPct
	//    back to configured 30% on the very first outgoing parity or PUSH packet.
	time.Sleep(50 * time.Millisecond)
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 16), peer) // simulated smux keepalive
	sn++
	time.Sleep(90 * time.Millisecond) // total ~140ms >= 120ms fecIdleReset without continuous flow

	// Parity packet arriving right after idle must NOT be pruned and must restore full 10/3 (30%)!
	beforeBytes := stub.written
	for pIdx := uint32(0); pIdx < 3; pIdx++ {
		_, err := pacer.WriteTo(makeFECParityPkt(36+pIdx, 1200), peer)
		if err != nil {
			t.Fatalf("WriteTo parity after idle: %v", err)
		}
	}
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected idle reset to restore activeFECPct=30%%, got %d%%", got)
	}
	if stub.written-beforeBytes != 3*1200 {
		t.Fatalf("expected all 3 parity shards sent after idle reset, wrote %d bytes", stub.written-beforeBytes)
	}
}

func TestClientPoolSharedHostPacer(t *testing.T) {
	cfg := config.KCPConfig{
		Mode:          "brutal",
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	shared := NewHostPacerTable()
	p1 := WrapBrutalPacketConnShared(&stubPacketConn{}, cfg, shared).(*PacedPacketConn)
	p2 := WrapBrutalPacketConnShared(&stubPacketConn{}, cfg, shared).(*PacedPacketConn)
	defer p1.Close()
	defer p2.Close()

	srv := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 40443}
	if p1.getPeer(srv).host != p2.getPeer(srv).host {
		t.Fatalf("expected sibling client slots bound to same HostPacerTable to share hostPacer")
	}
	if p1.KCPBucket(srv) != p2.KCPBucket(srv) {
		t.Fatalf("expected sibling client slots bound to same HostPacerTable to share KCPBucket")
	}
	// Updating negotiated bandwidth on slot 1 must immediately reflect on slot 2.
	p1.SetHostTargetMbps(srv, 180)
	if got := p2.Stats().EffectiveTargetMbps; got < 179.0 || got > 181.0 {
		t.Fatalf("expected shared negotiated target 180 Mbps on slot 2, got %.1f", got)
	}
}

func TestAutoTuneCleanRouteProbeAndPolicerKnee(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    250,
		MaxBandwidthMbps: 1200,
		BrutalBurstKB:    48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 30), Port: 40443}
	hp := pacer.getPeer(peer).host

	sn := uint32(1)
	runWindow := func(newPkts, retransPkts int, ackedMbps float64) {
		if ackedMbps > 0 {
			ackedSegs := uint64((ackedMbps * 1_000_000.0 / 8.0 * 0.300) / pacer.segPayloadB)
			hp.winAckedSegs.Store(ackedSegs)
		} else {
			hp.winAckedSegs.Store(0)
		}
		for i := 0; i < newPkts-1; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		for i := 0; i < retransPkts; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
		}
		// Advance window past 250ms (and simulated lastProbeAt) just before the final packet closes the window.
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		if !hp.lastProbeAt.IsZero() {
			hp.lastProbeAt = hp.lastProbeAt.Add(-300 * time.Millisecond)
		}
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	// 1. Clean 0% loss delivery up to a 720 Mbps bottleneck should ramp 250 -> >720 Mbps in 6 windows.
	for w := 0; w < 6; w++ {
		curTarget := pacer.Stats().EffectiveTargetMbps
		acked := curTarget
		if acked > 720.0 {
			acked = 720.0
		}
		runWindow(64, 0, acked)
	}
	ramped := pacer.Stats().EffectiveTargetMbps
	if ramped < 720.0 {
		t.Fatalf("expected auto_tune clean probe to ramp >= 720 Mbps, got %.1f Mbps", ramped)
	}

	// 2. Simulate hitting the 720 Mbps port policer knee across 2 consecutive bulk windows
	//    (6000 new + 400 retransmits = 6.25% loss >= 25% of expected rate).
	//    Must back off cleanly near 0.92 * 720 (~662 Mbps) WITHOUT 1/(1-loss) wire blowup,
	//    without jumping FEC back to 30%, and preserve clean baseline across immediate drain windows!
	hp.mu.Lock()
	hp.activeFECPct.Store(0)
	hp.mu.Unlock()
	runWindow(6000, 400, 720.0)
	runWindow(6000, 400, 720.0)
	st := pacer.Stats()
	if st.EffectiveTargetMbps >= 710.0 || st.EffectiveTargetMbps < 600.0 {
		t.Fatalf("expected policer-knee backoff in [600, 710), got %.1f Mbps", st.EffectiveTargetMbps)
	}
	if st.WireMbps > 960.0 {
		t.Fatalf("expected clean-baseline policer-knee to avoid 1/(1-loss) blowup, got WireMbps=%.1f", st.WireMbps)
	}
	if st.ActiveFECPct != 0 {
		t.Fatalf("expected probe policer-knee to keep FEC at 0%% during drain, got %d%%", st.ActiveFECPct)
	}
	// Immediate post-knee drain window (within fecHoldUntil) must NOT wipe hasCleanBaseline.
	runWindow(6000, 600, 650.0)
	hp.mu.Lock()
	keptClean := hp.hasCleanBaseline
	// Simulate an ACK-compression spike inflating maxDeliveredBps above current target,
	// then trigger another policer knee: target MUST back off monotonically, never jump up.
	preKnee := hp.effectiveTargetBps
	hp.maxDeliveredBps = preKnee * 1.6
	hp.probingUp = true
	hp.cruiseUntil = time.Time{}
	hp.mu.Unlock()
	if !keptClean {
		t.Fatalf("expected immediate post-knee drain window to preserve hasCleanBaseline")
	}
	runWindow(6000, 400, 500.0)
	runWindow(6000, 400, 500.0)
	hp.mu.Lock()
	postKnee := hp.effectiveTargetBps
	hp.mu.Unlock()
	if postKnee >= preKnee {
		t.Fatalf("expected monotonic policer-knee backoff below %.1f, got %.1f", preKnee, postKnee)
	}

	// 3. Verify ctrlOpMaxBandwidth negotiation over MockPair (server 1200 vs client 900 -> 900).
	cliLink, srvLink := rawlink.NewMockPair()
	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.11"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x66},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.11"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvCfg, _ := config.Parse([]byte("psk: maxbw-psk\nserver_addr: 203.0.113.11:443\nlisten_addr: 203.0.113.11:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  max_bandwidth_mbps: 1200\n"))
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	cliCfg, _ := config.Parse([]byte("psk: maxbw-psk\nserver_addr: 203.0.113.11:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 250\n  max_bandwidth_mbps: 900\n"))
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	stConn, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stConn.Close()

	wantMaxBps := 900.0 * 1_000_000.0 / 8.0
	dl := time.Now().Add(2 * time.Second)
	gotMaxBps := 0.0
	for time.Now().Before(dl) {
		srv.paced.peersMu.RLock()
		for _, shp := range srv.paced.hosts {
			shp.mu.Lock()
			gotMaxBps = shp.probeMaxBps
			shp.mu.Unlock()
		}
		srv.paced.peersMu.RUnlock()
		if gotMaxBps == wantMaxBps {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if gotMaxBps != wantMaxBps {
		t.Fatalf("expected negotiated server probeMaxBps=%.0f (900M), got %.0f", wantMaxBps, gotMaxBps)
	}
}

func TestAutoTuneFastCleanFECScaleDown(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 40), Port: 40443}
	hp := pacer.getPeer(peer).host

	sn := uint32(1)
	sendBulkWindow := func() {
		for i := 0; i < 399; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}

	// Window 1: still 30% (requires 2 high-rate clean windows).
	sendBulkWindow()
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("window 1 expected 30%% FEC, got %d%%", got)
	}
	// Windows 2..4: fast -10% per window -> 20% -> 10% -> 0%.
	for _, want := range []int32{20, 10, 0} {
		sendBulkWindow()
		if got := hp.activeFECPct.Load(); got != want {
			t.Fatalf("expected fast clean FEC scale-down to %d%%, got %d%%", want, got)
		}
	}

	// Sudden 20% loss spike must snap right back to 30%.
	for i := 0; i < 16; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}
	for i := 0; i < 3; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 64), peer)
	if got := hp.activeFECPct.Load(); got != 30 {
		t.Fatalf("expected loss spike to restore 30%% FEC, got %d%%", got)
	}
	// Subsequent clean-fast windows must stop at fecFloorPct (10%), avoiding 0% oscillation.
	for w := 0; w < 15; w++ {
		sendBulkWindow()
	}
	if got := hp.activeFECPct.Load(); got != 10 {
		t.Fatalf("expected post-loss clean-fast floor at 10%% FEC, got %d%%", got)
	}
}

// delayedRawLink adds a fixed one-way propagation delay while preserving packet order
// (like netem delay without jitter), so lossless test links never see reorder-induced
// spurious KCP fast retransmits.
type delayedRawLink struct {
	rawlink.RawLink
	delay  time.Duration
	once   sync.Once
	mu     sync.Mutex
	closed bool
	q      chan delayedPkt
	done   chan struct{}
}

type delayedPkt struct {
	due  time.Time
	data []byte
}

func (d *delayedRawLink) start() {
	d.q = make(chan delayedPkt, 65536)
	d.done = make(chan struct{})
	go func() {
		defer close(d.done)
		for pkt := range d.q {
			if wait := time.Until(pkt.due); wait > 0 {
				time.Sleep(wait)
			}
			_ = d.RawLink.WritePacketData(pkt.data)
		}
	}()
}

func (d *delayedRawLink) WritePacketData(data []byte) error {
	d.once.Do(d.start)
	cp := append([]byte(nil), data...)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	select {
	case d.q <- delayedPkt{due: time.Now().Add(d.delay), data: cp}:
	default: // queue overflow: tail drop like a real bottleneck
	}
	return nil
}

func (d *delayedRawLink) Close() error {
	d.once.Do(d.start)
	err := d.RawLink.Close()
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.q)
	}
	d.mu.Unlock()
	<-d.done
	return err
}

func TestAutoTuneHighRTTWindowAndIntervalE2E(t *testing.T) {
	cliRaw, srvRaw := rawlink.NewMockPair()
	cliLink := &delayedRawLink{RawLink: cliRaw, delay: 35 * time.Millisecond}
	srvLink := &delayedRawLink{RawLink: srvRaw, delay: 35 * time.Millisecond}

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.12"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x77},
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.12"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	// Keep enough configured bandwidth that the 4 MiB payload crosses the
	// 4 MB/s bulk threshold even under the CI race detector.
	srvCfg, err := config.Parse([]byte("psk: rtt-tune-psk\nserver_addr: 203.0.113.12:443\nlisten_addr: 203.0.113.12:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 1000\n  data_shards: 10\n  parity_shards: 3\n"))
	if err != nil {
		t.Fatalf("config.Parse server: %v", err)
	}
	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	srv, err := NewServer(srvConn, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()
	defer srvLink.Close()

	cliCfg, _ := config.Parse([]byte("psk: rtt-tune-psk\nserver_addr: 203.0.113.12:443\nkcp:\n  mode: brutal\n  bandwidth_mbps: 1000\n  data_shards: 10\n  parity_shards: 3\n"))
	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher, VerifyChecksum: true, HandshakeTimeout: 4 * time.Second,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Transfer 4 MiB over ~70ms RTT so multiple 250ms auto_tune windows fire and sample SRTT.
	payload := make([]byte, 4*1024*1024)
	_, _ = rand.Read(payload[1:])
	payload[0] = 0x01

	// The transfer finishes as soon as ReadAll returns; a final idle auto-tune
	// window can legitimately reset appliedInterval back to 10 after the bulk
	// phase ends. Sample the tuned interval while the bulk transfer is active so
	// the assertion checks tuning behavior rather than the post-transfer state.
	var maxTunedInterval atomic.Int32
	stopSampler := make(chan struct{})
	var samplerWG sync.WaitGroup
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case <-ticker.C:
				srv.paced.peersMu.RLock()
				for _, shp := range srv.paced.hosts {
					shp.mu.Lock()
					cur := int32(shp.appliedInterval)
					shp.mu.Unlock()
					if cur > maxTunedInterval.Load() {
						maxTunedInterval.Store(cur)
					}
				}
				srv.paced.peersMu.RUnlock()
			}
		}
	}()

	go func() {
		_, _ = st.Write(payload)
		if cw, ok := st.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	got, err := io.ReadAll(st)
	close(stopSampler)
	samplerWG.Wait()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo payload mismatch: got %d want %d", len(got), len(payload))
	}

	var gotSRTT int32
	var gotWnd int
	srv.paced.peersMu.RLock()
	for _, shp := range srv.paced.hosts {
		shp.mu.Lock()
		gotSRTT = shp.minSRTTMs
		gotWnd = shp.appliedWnd
		shp.mu.Unlock()
	}
	srv.paced.peersMu.RUnlock()
	gotInt := int(maxTunedInterval.Load())

	if gotSRTT < 55 {
		t.Fatalf("expected sampled minSRTTMs >= 55ms on 70ms RTT link, got %dms", gotSRTT)
	}
	if gotInt < 25 || gotInt > 90 {
		t.Fatalf("expected SRTT-tuned bulk KCP interval in [25, 90], got %d", gotInt)
	}
	if gotWnd < 256 || gotWnd > maxSafeKCPWindow {
		t.Fatalf("expected valid KCP window in [256, %d], got %d", maxSafeKCPWindow, gotWnd)
	}
}

func TestWireRatePacingAndQueueCongestionBackoff(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100, // true wire-rate budget
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 60), Port: 40443}
	hp := pacer.getPeer(peer).host

	// 1. Wire-rate initialization: wireBps == 100 Mbps and kcpBucketBps scaled strictly below wireBps.
	hp.mu.Lock()
	initWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	initAdmitMbps := hp.kcpBucketBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if initWireMbps < 99.5 || initWireMbps > 100.5 {
		t.Fatalf("expected wireBps=100 Mbps, got %.2f Mbps", initWireMbps)
	}
	if initAdmitMbps >= 80.0 || initAdmitMbps <= 60.0 {
		t.Fatalf("expected kcpBucketBps ~69 Mbps inside 100 Mbps wire budget at 30%% FEC, got %.2f Mbps", initAdmitMbps)
	}

	// 2. Verify WriteTo debits wireBytes (payload + 84B IPv4 framing overhead).
	pkt := makeKCPPkt(true, kcpCmdPush, 1, 1200)
	hp.mu.Lock()
	hp.tokens = 10000
	hp.lastRefill = time.Now().Add(time.Second) // prevent refill from changing delta
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(pkt, peer)
	hp.mu.Lock()
	debited := 10000 - hp.tokens
	hp.mu.Unlock()
	wantDebit := float64(len(pkt) + wireOverheadIPv4)
	if debited != wantDebit {
		t.Fatalf("expected wire byte debit %.0f, got %.0f", wantDebit, debited)
	}

	// 3. Verify cold-start queue-bloat backoff steps BELOW ceilingTargetBps down to <20 Mbps
	//    and suppresses auto_fec escalation when SRTT is severely inflated.
	stub2 := &stubPacketConn{}
	cfg2 := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer2 := WrapBrutalPacketConn(stub2, cfg2).(*PacedPacketConn)
	defer pacer2.Close()
	peer2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 61), Port: 40443}
	// Register a real KCP session so hasSessTelemetry==true path runs, then seed SRTT bloat.
	sess, err := kcp.NewConn2(peer2, nil, 10, 3, stub2)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer2.RegisterKCPSession(peer2, sess)
	hp2 := pacer2.getPeer(peer2).host

	// Under congested SRTT, updateAutoFECLocked must never escalate FEC.
	hp2.mu.Lock()
	hp2.activeFECPct.Store(20)
	hp2.congested = true
	hp2.lossEWMA = 0.40
	hp2.winNew = 256
	chg := pacer2.updateAutoFECLocked(hp2, time.Now(), 0.40, true, true, true)
	hp2.mu.Unlock()
	if chg.newPct != 0 || hp2.activeFECPct.Load() != 20 {
		t.Fatalf("expected congested SRTT to suppress auto_fec escalation, got chg=%+v active=%d", chg, hp2.activeFECPct.Load())
	}

	// Verify updateWireBpsLocked suppresses 1/(1-loss) inflation while congested.
	hp2.mu.Lock()
	hp2.effectiveTargetBps = 18 * 1_000_000.0 / 8.0
	hp2.lossEWMA = 0.40
	hp2.congested = true
	pacer2.updateWireBpsLocked(hp2)
	congestedWireMbps := hp2.wireBps * 8.0 / 1_000_000.0
	hp2.mu.Unlock()
	if congestedWireMbps > 18.5 {
		t.Fatalf("expected congested wireBps <= 18 Mbps without 1/(1-loss) blowup, got %.2f Mbps", congestedWireMbps)
	}
}

func TestRXRawLossEstimator(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	feed := func(peer *net.UDPAddr, sns []uint32) (int, bool) {
		ps := pacer.getPeer(peer)
		for _, sn := range sns {
			pkt := makeKCPPkt(true, kcpCmdPush, sn, 200)
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
			pacer.recordIncomingPacketForPeer(ps, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
		}
		return pacer.HostObservedLossPct(peer)
	}

	// 1. Clean 0% stream.
	p1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 70), Port: 443}
	sns := make([]uint32, 0, 200)
	for i := uint32(1); i <= 200; i++ {
		sns = append(sns, i)
	}
	if pct, ok := feed(p1, sns); !ok || pct != 0 {
		t.Fatalf("clean stream: got (%d%%, %v), want (0%%, true)", pct, ok)
	}

	// 2. Clean stream with local reorder (swap pairs every 20) and late RTO duplicates (diff < -8).
	p2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 71), Port: 443}
	reord := make([]uint32, 0, 220)
	for i := uint32(1); i <= 200; i++ {
		if i%20 == 5 {
			reord = append(reord, i+1, i)
			i++
			continue
		}
		reord = append(reord, i)
		if i > 40 && i%40 == 0 {
			reord = append(reord, i-30) // late RTO duplicate
		}
	}
	if pct, ok := feed(p2, reord); !ok || pct != 0 {
		t.Fatalf("reordered+dup stream: got (%d%%, %v), want (0%%, true)", pct, ok)
	}

	// 3. 10% random drops (drop every 10th packet).
	p3 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 72), Port: 443}
	drop10 := make([]uint32, 0, 400)
	for i := uint32(1); i <= 400; i++ {
		if i%10 != 0 {
			drop10 = append(drop10, i)
		}
	}
	if pct, ok := feed(p3, drop10); !ok || pct < 7 || pct > 13 {
		t.Fatalf("10%% drop stream: got (%d%%, %v), want ~10%%", pct, ok)
	}

	// 4. 20% random drops (drop every 5th packet).
	p4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 73), Port: 443}
	drop20 := make([]uint32, 0, 400)
	for i := uint32(1); i <= 400; i++ {
		if i%5 != 0 {
			drop20 = append(drop20, i)
		}
	}
	if pct, ok := feed(p4, drop20); !ok || pct < 16 || pct > 24 {
		t.Fatalf("20%% drop stream: got (%d%%, %v), want ~20%%", pct, ok)
	}
}

type fakeAckPacketConn struct {
	mu     sync.Mutex
	raddr  net.Addr
	rxCh   chan []byte
	txCh   chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeAckPacketConn(raddr net.Addr) *fakeAckPacketConn {
	return &fakeAckPacketConn{
		raddr:  raddr,
		rxCh:   make(chan []byte, 64),
		txCh:   make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (f *fakeAckPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-f.rxCh:
		n := copy(p, pkt)
		return n, f.raddr, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeAckPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case f.txCh <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeAckPacketConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeAckPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakeAckPacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeAckPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeAckPacketConn) SetWriteDeadline(time.Time) error { return nil }

func makeFECACKPkt(conv, ts, sn, una uint32) []byte {
	pkt := make([]byte, 8+kcpMinHeader)
	binary.LittleEndian.PutUint32(pkt[0:4], 1)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pkt[6:8], uint16(kcpMinHeader+2))
	binary.LittleEndian.PutUint32(pkt[8:12], conv)
	pkt[12] = 82 // IKCP_CMD_ACK
	binary.LittleEndian.PutUint16(pkt[14:16], 1024)
	binary.LittleEndian.PutUint32(pkt[16:20], ts)
	binary.LittleEndian.PutUint32(pkt[20:24], sn)
	binary.LittleEndian.PutUint32(pkt[24:28], una)
	return pkt
}

func TestAutoFECNoScaleDownDuringCongestion(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 81), Port: 40443}
	hp := pacer.getPeer(peer).host

	hp.mu.Lock()
	hp.activeFECPct.Store(30)
	hp.fecColdFastConverge = true
	hp.fecWarmupDone = true
	hp.fecDownSince = time.Now().Add(-5 * time.Second)
	hp.lossEWMA = 0.0
	hp.winNew = 256
	// allowScaleDown=false (congestion / drain active) must block cold-converge scale-down.
	chg := pacer.updateAutoFECLocked(hp, time.Now(), 0.0, false, true, true)
	hp.mu.Unlock()
	if chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
		t.Fatalf("expected congestion to hold FEC at 30%%, got chg=%+v active=%d%%", chg, hp.activeFECPct.Load())
	}

	// Verify lossEWMA does not decay toward 0% during isQueueCongested windows.
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	if _, err := sess.Write([]byte("seed")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var outPkt []byte
	select {
	case outPkt = <-mc.txCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial KCP packet")
	}
	baseTS := binary.LittleEndian.Uint32(outPkt[16:20])
	// First ACK initializes rx_srtt=260ms directly, while hp.minSRTTMs=120ms -> srttInflated=true.
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.lossEWMA = 0.20
	hp.activeFECPct.Store(30)
	hp.fecColdFastConverge = true
	hp.fecWarmupDone = true
	hp.fecDownSince = time.Now().Add(-5 * time.Second)
	hp.mu.Unlock()
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sess.GetSRTT() < 200 {
		t.Fatalf("expected seeded SRTT >= 200ms, got %dms", sess.GetSRTT())
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	for i := uint32(1); i <= 20; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 200), peer)
	}
	hp.mu.Lock()
	gotLoss := hp.lossEWMA
	gotFEC := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if gotLoss < 0.19 {
		t.Fatalf("expected lossEWMA preserved during queue congestion, got %.3f", gotLoss)
	}
	if gotFEC != 30 {
		t.Fatalf("expected FEC held at 30%% during queue congestion, got %d%%", gotFEC)
	}
}

func TestBBRDrainAndNonSpiralBackoff(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 82), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	if _, err := sess.Write([]byte("seed")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	var outPkt []byte
	select {
	case outPkt = <-mc.txCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for KCP packet")
	}
	baseTS := binary.LittleEndian.Uint32(outPkt[16:20])
	seedAt := time.Now()
	// Inject high SRTT (260ms vs minSRTTMs=120ms -> srttSevere=true).
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	bottleWire := 100.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.minSRTTAt = time.Now()
	hp.peakDelivWireBps = bottleWire
	hp.peakDelivAt = time.Now()
	hp.effectiveTargetBps = 250.0 * 1_000_000.0 / 8.0
	hp.rttBloatStreak = 1 // 2nd consecutive severely bloated window triggers hystartExit into Drain
	pacer.updateWireBpsLocked(hp)
	hp.winStart = time.Now()
	hp.mu.Unlock()

	for i := uint32(1); i < 1300; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1300, 64), peer)

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	capMbps := hp.knownWireCapBps * 8.0 / 1_000_000.0
	drainWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	gain := hp.drainGain
	inDrain := !hp.drainUntil.IsZero()
	lastSRTT := hp.lastSRTTMs
	minSRTT := hp.minSRTTMs
	hp.mu.Unlock()
	if !inDrain || gain != 0.50 {
		t.Fatalf("expected severity-scaled Drain gain 0.50 (260ms > 2x120ms), got inDrain=%v gain=%.2f lastSRTT=%d minSRTT=%d sessSRTT=%d", inDrain, gain, lastSRTT, minSRTT, sess.GetSRTT())
	}
	if effMbps < 90.0 || effMbps > 100.0 {
		t.Fatalf("expected steady target locked near 96%% of 100M peak, got %.1f Mbps", effMbps)
	}
	if capMbps < 95.0 || capMbps > 102.0 {
		t.Fatalf("expected knownWireCapBps near 98 Mbps, got %.1f Mbps", capMbps)
	}
	if drainWireMbps >= 55.0 || drainWireMbps < 40.0 {
		t.Fatalf("expected temporary Drain wire rate ~48 Mbps, got %.1f Mbps", drainWireMbps)
	}

	// Verify escalating SRTT while already in Drain deepens drainGain to 0.25 WITHOUT re-slashing effectiveTargetBps.
	for range 24 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-420, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline = time.Now().Add(time.Second)
	for sess.GetSRTT() <= 320 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	for i := uint32(1301); i < 2000; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2000, 64), peer)
	hp.mu.Lock()
	deepGain := hp.drainGain
	deepEffMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if deepGain != 0.25 {
		t.Fatalf("expected deep Drain gain 0.25 on rising SRTT during Drain, got %.2f", deepGain)
	}
	if deepEffMbps != effMbps {
		t.Fatalf("expected deep Drain to preserve effectiveTargetBps=%.1f Mbps, got %.1f Mbps", effMbps, deepEffMbps)
	}

	// Verify draining SRTT back to ~120ms exits Drain and restores ~96 Mbps cruising rate.
	for range 40 {
		curTS := baseTS + uint32(time.Since(seedAt).Milliseconds())
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), curTS-120, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline = time.Now().Add(time.Second)
	for sess.GetSRTT() > 138 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.drainStartAt = time.Now().Add(-200 * time.Millisecond)
	hp.mu.Unlock()
	for i := uint32(2001); i <= 2020; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}
	hp.mu.Lock()
	afterDrain := !hp.drainUntil.IsZero()
	restoredWireMbps := hp.wireBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if afterDrain {
		t.Fatal("expected Drain to exit once netSRTT recovered near minSRTT")
	}
	if restoredWireMbps < 90.0 {
		t.Fatalf("expected wire rate restored near ~96 Mbps after Drain exit, got %.1f Mbps", restoredWireMbps)
	}
}

func TestRXLossBootstrapAndAckOnlyFEC(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	// 1. Unbiased bootstrap: 50 packets with 10% loss (drop every 10th) reports >=8% immediately.
	p1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 90), Port: 443}
	ps1 := pacer.getPeer(p1)
	for i := uint32(1); i <= 50; i++ {
		if i%10 == 0 {
			continue
		}
		pkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
		pacer.recordIncomingPacketForPeer(ps1, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	if pct, ok := pacer.HostObservedLossPct(p1); !ok || pct < 8 || pct > 13 {
		t.Fatalf("bootstrap 50 pkts @10%% loss: got (%d%%, %v), want [8%%,13%%]", pct, ok)
	}

	// 2. ACK-only dynamic-FEC receiver upgrades uplink FEC tier when downlink sees 40% loss.
	p2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 91), Port: 443}
	pacer.EnableHostDynamicFEC(p2)
	ps2 := pacer.getPeer(p2)
	ps2.host.activeFECPct.Store(0)
	for i := uint32(1); i <= 60; i++ {
		if i%5 == 1 || i%5 == 3 {
			continue // 40% drop
		}
		pkt := makeKCPPkt(true, kcpCmdPush, i, 200)
		una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
		pacer.recordIncomingPacketForPeer(ps2, una, len(pkt), hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	if got := ps2.host.activeFECPct.Load(); got < 40 {
		t.Fatalf("ACK-only receiver at 40%% loss expected uplink FEC >= 40%%, got %d%%", got)
	}

	// 3. ReinjectPolicy denies reinjection below 150 Mbps and allows at >=150 Mbps with loss >=2%.
	hp := ps1.host
	hp.mu.Lock()
	hp.knownWireCapBps = 100.0 * 1_000_000.0 / 8.0
	hp.congested = false
	hp.mu.Unlock()
	if allow, _ := pacer.ReinjectPolicy(p1); allow {
		t.Fatal("expected ReinjectPolicy=false when cap < 150 Mbps")
	}
	hp.mu.Lock()
	hp.knownWireCapBps = 200.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	if allow, _ := pacer.ReinjectPolicy(p1); !allow {
		t.Fatal("expected ReinjectPolicy=true when cap=200 Mbps and loss>=2%%")
	}
}

func TestHighLossPureACKRedundancy(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 95), Port: 443}
	hp := pacer.getPeer(peer).host
	ackPkt := makeKCPPkt(true, 82, 1, 0) // IKCP_CMD_ACK = 82

	check := func(name string, loss float64, hasRX bool, congested bool, wantDup int32, wantPkts int) {
		t.Helper()
		stub.written = 0
		hp.mu.Lock()
		hp.lossEWMA = loss
		hp.rxLossHasSample.Store(hasRX)
		if hasRX {
			hp.rxRawLossEWMA = loss
		} else {
			hp.rxRawLossEWMA = 0
		}
		hp.randomLossProven = false
		hp.congested = congested
		pacer.updateAckDupLocked(hp)
		gotDup := hp.ackDupCount.Load()
		hp.mu.Unlock()
		if gotDup != wantDup {
			t.Fatalf("%s: ackDupCount=%d, want %d", name, gotDup, wantDup)
		}
		if _, err := pacer.WriteTo(ackPkt, peer); err != nil {
			t.Fatalf("%s: WriteTo: %v", name, err)
		}
		gotSent := stub.written / len(ackPkt)
		if stub.written != wantPkts*len(ackPkt) {
			t.Fatalf("%s: WriteTo emitted %d packets (%d bytes), want %d", name, gotSent, stub.written, wantPkts)
		}
	}

	check("0pct", 0.00, true, false, 0, 1)
	check("10pct", 0.10, true, false, 0, 1)
	check("20pct", 0.20, true, false, 1, 2)
	check("40pct", 0.40, true, false, 2, 3)
	// Receiver-measured physical loss keeps pure-ACK redundancy active even while congested.
	check("40pct-congested-rx", 0.40, true, true, 2, 3)
	// Sender-side loss alone stays suppressed during congestion.
	check("40pct-congested-tx-only", 0.40, false, true, 0, 1)
}

func TestStartupJitterDoesNotCollapseToFloor(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 96), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 700,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Seed a low minSRTT then spike SRTT severely (120ms -> 260ms) with ~0 delivery.
	baseTS := uint32(time.Now().UnixMilli())
	mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-260, 0, 1)
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 120
	hp.minSRTTAt = time.Now()
	hp.effectiveTargetBps = 700.0 * 1_000_000.0 / 8.0
	hp.bbrState = bbrStartup
	hp.startupCapBps = 64.0 * 1_000_000.0 / 8.0
	hp.startupBestDeliv = 0
	hp.peakDelivWireBps = 0
	hp.knownWireCapBps = 0
	// Simulate tiny 0.2 Mbps delivery sample (enough to be >0, far below 4 Mbps floor).
	hp.winAckedSegs.Store(5)
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	knownCap := hp.knownWireCapBps
	state := hp.bbrState
	hp.mu.Unlock()

	if effMbps < 100.0 {
		t.Fatalf("transient startup jitter with near-zero delivery collapsed effectiveTargetBps to %.1f Mbps (want >= 100 Mbps)", effMbps)
	}
	if knownCap != 0 {
		t.Fatalf("transient startup jitter pinned knownWireCapBps=%.1f Mbps, want 0", knownCap*8.0/1_000_000.0)
	}
	if state != bbrStartup {
		t.Fatalf("expected to stay in bbrStartup on near-zero delivery jitter, got state=%d", state)
	}
}

func TestMixedVersionClientsSameIPNoExtFECLeak(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOff := false
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 200,
		AutoTune:      &autoTuneOff,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 97), Port: 443}
	v150Sess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 v150: %v", err)
	}
	defer v150Sess.Close()
	v141Sess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 v141: %v", err)
	}
	defer v141Sess.Close()

	pacer.RegisterKCPSession(peer, v150Sess)
	pacer.EnableSessionFECCaps(peer, v150Sess, true, true, true)
	pacer.RegisterKCPSession(peer, v141Sess)
	pacer.EnableSessionFECCaps(peer, v141Sess, true, false, false)

	if got := pacer.SessionMaxFECPct(peer, v150Sess); got != extMaxFECPct {
		t.Fatalf("v150 SessionMaxFECPct=%d, want %d", got, extMaxFECPct)
	}
	if got := pacer.SessionMaxFECPct(peer, v141Sess); got != dynamicMaxFECPct {
		t.Fatalf("v141 SessionMaxFECPct=%d, want %d", got, dynamicMaxFECPct)
	}

	hp := pacer.getPeer(peer).host
	for _, pct := range []int{45, 80} {
		hp.mu.Lock()
		pacer.setActiveFECLocked(hp, pct)
		v141Caps := hp.sessCaps[v141Sess]
		v150Caps := hp.sessCaps[v150Sess]
		hp.mu.Unlock()

		if got := v150Sess.DynamicFECTier(); got < 4 {
			t.Fatalf("pct=%d: v150 tier=%d, want >= 4 (K=40)", pct, got)
		}
		if got := v141Sess.DynamicFECTier(); got > 2 {
			t.Fatalf("pct=%d: v141 leaked tier=%d, want <= 2", pct, got)
		}
		if v141Caps&sessCapTail != 0 || v141Caps&sessCapExt != 0 {
			t.Fatalf("pct=%d: v141 leaked caps=%#x", pct, v141Caps)
		}
		if v150Caps&(sessCapTail|sessCapExt) != (sessCapTail | sessCapExt) {
			t.Fatalf("pct=%d: v150 missing caps=%#x", pct, v150Caps)
		}
	}

	// Unregistering the v1.5.0 session must clear host extFEC/tailFEC and clamp activeFECPct.
	pacer.UnregisterKCPSession(peer, v150Sess)
	hp.mu.Lock()
	extOn := hp.extFEC.Load()
	tailOn := hp.tailFEC.Load()
	actPct := hp.activeFECPct.Load()
	hp.mu.Unlock()
	if extOn || tailOn {
		t.Fatalf("expected extFEC=false tailFEC=false after v150 unregistered, got ext=%v tail=%v", extOn, tailOn)
	}
	if actPct > dynamicMaxFECPct {
		t.Fatalf("expected activeFECPct clamped <= %d, got %d", dynamicMaxFECPct, actPct)
	}

	// Newly registered legacy session must start safely at tier 0.
	legacySess, err := kcp.NewConn2(peer, nil, 10, 3, stub)
	if err != nil {
		t.Fatalf("NewConn2 legacy: %v", err)
	}
	defer legacySess.Close()
	pacer.RegisterKCPSession(peer, legacySess)
	if got := legacySess.DynamicFECTier(); got != 0 {
		t.Fatalf("new session inherited tier=%d, want 0", got)
	}
}

func TestRealWANJitterAndLossDoesNotCollapse(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 98), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 700,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	var sessions [3]*kcp.UDPSession
	for i := range sessions {
		s, err := kcp.NewConn2(peer, nil, 10, 3, mc)
		if err != nil {
			t.Fatalf("NewConn2[%d]: %v", i, err)
		}
		defer s.Close()
		sessions[i] = s
		pacer.RegisterKCPSession(peer, s)
	}

	// Single 250ms RTT spike on a 100ms base RTT link with low cold-start delivery (5 Mbps).
	baseTS := uint32(time.Now().UnixMilli())
	for _, s := range sessions {
		mc.rxCh <- makeFECACKPkt(s.GetConv(), baseTS-250, 0, 1)
	}
	deadline := time.Now().Add(time.Second)
	for sessions[0].GetSRTT() < 200 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 100
	hp.minSRTTAt = time.Now()
	hp.effectiveTargetBps = 700.0 * 1_000_000.0 / 8.0
	hp.bbrState = bbrStartup
	hp.startupCapBps = 64.0 * 1_000_000.0 / 8.0
	hp.startupBestDeliv = 0
	hp.peakDelivWireBps = 0
	hp.knownWireCapBps = 0
	hp.rttBloatStreak = 0
	hp.winAckedSegs.Store(140) // ~5 Mbps over 300ms
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	effMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	knownCap := hp.knownWireCapBps
	state := hp.bbrState
	hp.mu.Unlock()
	if effMbps < 100.0 {
		t.Fatalf("single WAN jitter spike collapsed effectiveTargetBps to %.1f Mbps (want >= 100 Mbps)", effMbps)
	}
	if knownCap != 0 {
		t.Fatalf("single WAN jitter spike pinned knownWireCapBps=%.1f Mbps, want 0", knownCap*8.0/1_000_000.0)
	}
	if state != bbrStartup {
		t.Fatalf("expected to remain in bbrStartup on single WAN jitter spike, got state=%d", state)
	}
}

func TestBaseRTTShiftRebasesMinSRTT(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 300,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	baseTS := uint32(time.Now().UnixMilli())
	for range 20 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-145, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline := time.Now().Add(time.Second)
	for sess.GetSRTT() < 135 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.minSRTTMs = 95
	hp.minSRTTAt = time.Now().Add(-20 * time.Second)
	hp.bbrState = bbrProbeBW
	hp.srttElevatedSince = time.Now().Add(-13 * time.Second)
	hp.srttElevatedMinMs = 140
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 64), peer)
	}

	hp.mu.Lock()
	gotMin := hp.minSRTTMs
	elevatedSince := hp.srttElevatedSince
	hp.mu.Unlock()
	if gotMin < 135 {
		t.Fatalf("expected minSRTTMs to rebase to ~140ms after 12s elevated unloaded RTT, got %dms", gotMin)
	}
	if !elevatedSince.IsZero() {
		t.Fatalf("expected srttElevatedSince reset after rebase, got %v", elevatedSince)
	}
}

func TestExplicitMaxBandwidthHardWireCap(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 200), Port: 40443}
	cap200Bps := 200.0 * 1_000_000.0 / 8.0
	cap150Bps := 150.0 * 1_000_000.0 / 8.0

	// 1. Init clamp when BandwidthMbps (300) > MaxBandwidthMbps (200) and pre-BBR 50% loss clamp.
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:             "brutal",
		MTU:              1350,
		SndWnd:           4096,
		RcvWnd:           4096,
		DataShards:       10,
		ParityShards:     3,
		BandwidthMbps:    300,
		MaxBandwidthMbps: 200,
		BrutalMaxLoss:    0.50,
		BrutalBurstKB:    32,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	if pacer.targetBps > cap200Bps {
		t.Fatalf("expected init targetBps <= 200 Mbps, got %.2f Mbps", pacer.targetBps*8/1e6)
	}
	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	if hp.ceilingTargetBps > cap200Bps || hp.effectiveTargetBps > cap200Bps || hp.wireBps > cap200Bps {
		t.Fatalf("host init exceeded 200 Mbps: ceil=%.1f eff=%.1f wire=%.1f",
			hp.ceilingTargetBps*8/1e6, hp.effectiveTargetBps*8/1e6, hp.wireBps*8/1e6)
	}
	// Pre-BBR fallback 1/(1-effLoss) with 50% loss must NOT double wireBps to 400 Mbps.
	hp.lossEWMA = 0.50
	hp.bbrStarted = false
	pacer.updateWireBpsLocked(hp)
	preBBRWire := hp.wireBps
	hp.lossEWMA = 0
	hp.mu.Unlock()
	if preBBRWire > cap200Bps {
		t.Fatalf("pre-BBR 50%% loss wireBps=%.2f Mbps exceeded 200 Mbps cap", preBBRWire*8/1e6)
	}

	// 2. BBR probeUp at 190 Mbps clamps gain so wireBps <= 200 Mbps, and at 196 Mbps skips probeUp.
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("kcp.NewConn2: %v", err)
	}
	sess.SetNoDelay(1, 10, 2, 1)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	defer pacer.UnregisterKCPSession(peer, sess)
	snNext := uint32(1)
	runProbeStep := func(startMbps float64) (uint8, float64, float64) {
		hp.mu.Lock()
		hp.bbrStarted = true
		hp.bbrState = bbrProbeBW
		hp.probeSubState = probeCruise
		hp.probingUp = false
		hp.probeGain = 1.0
		hp.hasCleanBaseline = true
		hp.congested = false
		hp.drainUntil = time.Time{}
		hp.drainGain = 1.0
		hp.cruiseUntil = time.Now().Add(-time.Second)
		hp.randomLossEst = 0
		hp.peerRawLoss = 0
		hp.minSRTTMs = 40
		hp.lastSRTTMs = 40
		hp.prevNetSRTTMs = 40
		hp.srttElevatedSince = time.Time{}
		hp.effectiveTargetBps = startMbps * 1_000_000.0 / 8.0
		hp.knownWireCapBps = 0
		hp.winNew = 2000
		hp.winRetrans = 0
		hp.winWireBytes = 0
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()
		for range 40 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, snNext, 64), peer)
			snNext++
		}
		hp.mu.Lock()
		sub, gain, wire := hp.probeSubState, hp.probeGain, hp.wireBps
		hp.mu.Unlock()
		return sub, gain, wire
	}
	sub190, gain190, wire190 := runProbeStep(190.0)
	if sub190 != probeUp {
		t.Fatalf("expected 190 Mbps to enter probeUp, got sub=%d", sub190)
	}
	if wire190 > cap200Bps+1 || gain190 > 200.0/190.0+1e-6 {
		t.Fatalf("expected probeUp at 190 Mbps clamped <= 200 Mbps, got gain=%.4f wire=%.2f Mbps", gain190, wire190*8/1e6)
	}
	sub196, _, wire196 := runProbeStep(196.0)
	if sub196 == probeUp {
		t.Fatalf("expected 196 Mbps (>=97%% of 200 Mbps hard cap) to stay out of probeUp")
	}
	if wire196 > cap200Bps+1 {
		t.Fatalf("expected wireBps <= 200 Mbps at 196 Mbps, got %.2f Mbps", wire196*8/1e6)
	}

	// 3. SeedHostResume(500, 40) clamped <= 200 Mbps.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.startupBestDeliv = 0
	hp.startupCapBps = 16.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	pacer.SeedHostResume(peer, 500, 40)
	hp.mu.Lock()
	resumedCap, resumedWire := hp.startupCapBps, hp.wireBps
	hp.mu.Unlock()
	if resumedCap > cap200Bps || resumedWire > cap200Bps {
		t.Fatalf("SeedHostResume exceeded 200 Mbps cap: startup=%.2f wire=%.2f Mbps", resumedCap*8/1e6, resumedWire*8/1e6)
	}

	// 4. SetHostMaxTargetMbps(150) clamps ceiling, effective, startup, wireBps, and tokens.
	hp.mu.Lock()
	hp.tokens = 1024 * 1024
	hp.knownWireCapBps = cap200Bps
	hp.mu.Unlock()
	pacer.SetHostMaxTargetMbps(peer, 150)
	hp.mu.Lock()
	ceil150, eff150, st150, kcap150, wire150, tok150 := hp.ceilingTargetBps, hp.effectiveTargetBps, hp.startupCapBps, hp.knownWireCapBps, hp.wireBps, hp.tokens
	maxBurst150 := pacer.burstFor(wire150)
	hp.mu.Unlock()
	if ceil150 > cap150Bps || eff150 > cap150Bps || st150 > cap150Bps || kcap150 > cap150Bps || wire150 > cap150Bps {
		t.Fatalf("SetHostMaxTargetMbps(150) did not clamp all rates: ceil=%.1f eff=%.1f st=%.1f kcap=%.1f wire=%.1f",
			ceil150*8/1e6, eff150*8/1e6, st150*8/1e6, kcap150*8/1e6, wire150*8/1e6)
	}
	if tok150 > maxBurst150 {
		t.Fatalf("SetHostMaxTargetMbps(150) tokens=%.0f exceeded maxBurst=%.0f", tok150, maxBurst150)
	}
	// SetHostTargetMbps(300) must remain clamped <= 150 Mbps when explicitMax=true.
	pacer.SetHostTargetMbps(peer, 300)
	hp.mu.Lock()
	afterCeil, afterEff, afterWire := hp.ceilingTargetBps, hp.effectiveTargetBps, hp.wireBps
	hp.mu.Unlock()
	if afterCeil > cap150Bps || afterEff > cap150Bps || afterWire > cap150Bps {
		t.Fatalf("SetHostTargetMbps(300) broke 150 Mbps explicitMax: ceil=%.1f eff=%.1f wire=%.1f",
			afterCeil*8/1e6, afterEff*8/1e6, afterWire*8/1e6)
	}
}

func TestBBRCleanPlateauDoesNotRatchetDown(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 211), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("kcp.NewConn2: %v", err)
	}
	sess.SetNoDelay(1, 10, 2, 1)
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)
	defer pacer.UnregisterKCPSession(peer, sess)

	// Seed session SRTT at ~165ms (high-BDP clean route) using kcp-go's monotonic timestamp base.
	if _, err := sess.Write([]byte("x")); err != nil {
		t.Fatalf("sess.Write probe: %v", err)
	}
	var kcpTS uint32
	select {
	case pkt := <-mc.txCh:
		if len(pkt) >= 20 {
			kcpTS = binary.LittleEndian.Uint32(pkt[16:20])
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for probe packet")
	}
	for range 25 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), kcpTS-165, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	dl := time.Now().Add(time.Second)
	for sess.GetSRTT() < 150 && time.Now().Before(dl) {
		time.Sleep(5 * time.Millisecond)
	}
	if srtt := sess.GetSRTT(); srtt < 140 || srtt > 220 {
		t.Fatalf("unexpected seeded SRTT=%dms", srtt)
	}

	hp := pacer.getPeer(peer).host
	target500 := 500.0 * 1_000_000.0 / 8.0
	decayed320 := 320.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.hasCleanBaseline = true
	hp.congested = false
	hp.drainUntil = time.Time{}
	hp.drainGain = 1.0
	hp.minSRTTMs = 165
	hp.lastSRTTMs = 165
	hp.prevNetSRTTMs = 165
	hp.minSRTTAt = time.Now()
	hp.srttElevatedSince = time.Time{}
	hp.effectiveTargetBps = target500
	hp.knownWireCapBps = 0
	hp.peakDelivWireBps = decayed320
	hp.peakDelivAt = time.Now().Add(-15 * time.Second)
	hp.probeCruiseDelivEWMA = decayed320
	hp.lossEWMA = 0.002
	hp.mu.Unlock()

	sn := uint32(1)
	// 1. Three rejected clean probeUp cycles (flat SRTT, <0.5% loss, stalled delivery)
	//    must HOLD effectiveTargetBps at 500 Mbps without ratcheting down to 320 Mbps.
	for i := 0; i < 3; i++ {
		hp.mu.Lock()
		hp.probeSubState = probeUp
		hp.probingUp = true
		hp.probeGain = 1.20
		hp.probeStartAt = time.Now().Add(-900 * time.Millisecond)
		hp.probeUpDelivSum = decayed320
		hp.probeUpDelivCnt = 1
		hp.probeCruiseDelivEWMA = decayed320
		hp.peakDelivWireBps = decayed320
		hp.fate.ResetProbe()
		hp.winNew = 2000
		hp.winRetrans = 4 // 0.2%
		hp.winWireBytes = uint64(320.0 * 1_000_000.0 / 8.0 * 0.3)
		hp.winStart = time.Now().Add(-300 * time.Millisecond)
		hp.mu.Unlock()

		for range 20 {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
			sn++
		}
		hp.mu.Lock()
		eff := hp.effectiveTargetBps
		sub := hp.probeSubState
		st, srtt, minR, lossE, pol := hp.bbrState, hp.lastSRTTMs, hp.minSRTTMs, hp.lossEWMA, hp.policerCapActive
		hp.mu.Unlock()
		if sub != probeCruise {
			t.Fatalf("cycle %d: expected return to probeCruise, got sub=%d", i, sub)
		}
		if eff < target500*0.999 {
			t.Fatalf("cycle %d: clean plateau ratcheted down effectiveTargetBps to %.1f Mbps, want 500.0 Mbps (state=%d srtt=%d min=%d lossEWMA=%.4f policer=%v)",
				i, eff*8/1e6, st, srtt, minR, lossE, pol)
		}
	}

	// 2. When a policer rejection occurs (excess loss >= 2%), backoff MUST still trigger.
	now := time.Now()
	hp.mu.Lock()
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeStartAt = now.Add(-900 * time.Millisecond)
	hp.probeUpDelivSum = decayed320
	hp.probeUpDelivCnt = 1
	hp.probeCruiseDelivEWMA = decayed320
	hp.peakDelivWireBps = decayed320
	hp.fate.ResetProbe()
	hp.fate.Record(phaseCruise, 1000, 10, now) // 1% baseline
	hp.fate.Record(phaseUp, 1000, 200, now)    // 20% policer spike
	hp.peerRawLossValid = false
	hp.lossEWMA = 0.05
	hp.winNew = 2000
	hp.winRetrans = 100 // 5%
	hp.winWireBytes = uint64(500.0 * 1_000_000.0 / 8.0 * 0.3)
	hp.winStart = now.Add(-300 * time.Millisecond)
	hp.mu.Unlock()

	for range 20 {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 64), peer)
		sn++
	}
	hp.mu.Lock()
	afterPolicer := hp.effectiveTargetBps
	hp.mu.Unlock()
	if afterPolicer >= target500*0.90 {
		t.Fatalf("expected policer rejection to back off below 450 Mbps, got %.1f Mbps", afterPolicer*8/1e6)
	}
}

func TestWideRxSeenMaskAbsorbsHighRateReordering(t *testing.T) {
	stub := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 212), Port: 40443}
	ps := pacer.getPeer(peer)

	// Send sn=1, jump ahead to sn=2..25 missing, then arrive at sn=26, and immediately deliver 2..25 out-of-order.
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 1)
	pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, 26)
	for sn := uint32(2); sn <= 25; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	ps.rxSNMu.Lock()
	reord := ps.rxPendingReord
	flushed := ps.rxTotalFlushed
	ps.rxSNMu.Unlock()
	if flushed != 26 || reord != 24 {
		t.Fatalf("expected flushed=26 reord=24 after OOB reorder burst, got flushed=%d reord=%d", flushed, reord)
	}
	// Trigger the next automatic flush (sn=27..34 => rxPendingExp=8) so SubtractReorder(24) runs.
	for sn := uint32(27); sn <= 34; sn++ {
		pacer.recordIncomingPacketForPeer(ps, 0, 1300, false, false, false, false, true, sn)
	}
	hp := ps.host
	hp.mu.Lock()
	gotExp, gotLost := hp.rxLossTracker.Totals()
	hp.mu.Unlock()
	if gotExp != 34 || gotLost != 0 {
		t.Fatalf("expected rxLossTracker Totals=(34, 0) after SubtractReorder, got (%d, %d)", gotExp, gotLost)
	}
}

func TestCoalescedACKAndPushInspection(t *testing.T) {
	stub := &stubPacketConn{}
	pacer := WrapBrutalPacketConn(stub, config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 100,
	}).(*PacedPacketConn)
	defer pacer.Close()

	// Build a single FEC data datagram containing:
	//   [8B FEC hdr (flag=0x00f1, sz=2+24+24+16)] [24B ACK sn=8 una=5] [24B PUSH sn=10 + 16B payload]
	kcpLen := kcpMinHeader + kcpMinHeader + 16
	pkt := make([]byte, fecHeaderLen+2+kcpLen)
	binary.LittleEndian.PutUint16(pkt[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pkt[6:8], uint16(2+kcpLen))

	ackOff := fecHeaderLen + 2
	pkt[ackOff+4] = kcpCmdAck
	binary.LittleEndian.PutUint32(pkt[ackOff+12:ackOff+16], 8)
	binary.LittleEndian.PutUint32(pkt[ackOff+16:ackOff+20], 5)
	binary.LittleEndian.PutUint32(pkt[ackOff+20:ackOff+24], 0)

	pushOff := ackOff + kcpMinHeader
	pkt[pushOff+4] = kcpCmdPush
	binary.LittleEndian.PutUint32(pkt[pushOff+12:pushOff+16], 10)
	binary.LittleEndian.PutUint32(pkt[pushOff+20:pushOff+24], 16)

	una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN := pacer.inspectIncoming(pkt)
	if !hasUNA || una != 5 || !isFECData || isFECParity || isBypass || !isPush || pushSN != 10 {
		t.Fatalf("inspectIncoming(ACK+PUSH) = (una=%d hasUNA=%v data=%v par=%v bypass=%v push=%v sn=%d), want (5, true, true, false, false, true, 10)",
			una, hasUNA, isFECData, isFECParity, isBypass, isPush, pushSN)
	}
	isACKOnly, outPush, outSN, _, _, _, _, _ := pacer.inspectOutgoing(pkt)
	if isACKOnly || !outPush || outSN != 10 {
		t.Fatalf("inspectOutgoing(ACK+PUSH) = (ackOnly=%v push=%v sn=%d), want (false, true, 10)", isACKOnly, outPush, outSN)
	}

	// Trailing bytes with an unknown KCP cmd must stop scanning cleanly.
	bad := append([]byte(nil), pkt...)
	bad[pushOff+4] = 0x7f
	if _, _, _, _, _, isPush, _ := pacer.inspectIncoming(bad); isPush {
		t.Fatal("inspectIncoming should reject unknown trailing cmd")
	}

	// Truncated trailing segment must not panic or match.
	trunc := pkt[:pushOff+kcpMinHeader+4]
	binary.LittleEndian.PutUint16(trunc[6:8], uint16(2+len(trunc)-(fecHeaderLen+2)))
	if _, _, _, _, _, isPush, _ := pacer.inspectIncoming(trunc); isPush {
		t.Fatal("inspectIncoming should reject truncated trailing PUSH segment")
	}

	// Pure ACK+WASK remains ACK-only and non-PUSH.
	pure := make([]byte, fecHeaderLen+2+2*kcpMinHeader)
	binary.LittleEndian.PutUint16(pure[4:6], fecTypeData)
	binary.LittleEndian.PutUint16(pure[6:8], uint16(2+2*kcpMinHeader))
	pure[ackOff+4] = kcpCmdAck
	pure[pushOff+4] = kcpCmdWask
	if isACKOnly, outPush, _, _, _, _, _, _ := pacer.inspectOutgoing(pure); !isACKOnly || outPush {
		t.Fatalf("inspectOutgoing(ACK+WASK) = (ackOnly=%v push=%v), want (true, false)", isACKOnly, outPush)
	}
}

func TestImprovingSRTTDoesNotTriggerFalseQueueBloat(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 213), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 120,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	// Seed session SRTT at ~80ms (lower than a stale initial minSRTTMs=107ms).
	baseTS := uint32(time.Now().UnixMilli())
	for range 20 {
		mc.rxCh <- makeFECACKPkt(sess.GetConv(), baseTS-80, 0, 1)
		time.Sleep(1 * time.Millisecond)
	}
	deadline := time.Now().Add(time.Second)
	for (sess.GetSRTT() < 70 || sess.GetSRTT() > 95) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	wantSRTT := sess.GetSRTT()

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrStartup
	hp.minSRTTMs = 107
	hp.lastSRTTMs = 107
	hp.minSRTTAt = time.Now()
	hp.startupCapBps = 32.0 * 1_000_000.0 / 8.0
	hp.effectiveTargetBps = hp.startupCapBps
	hp.winStart = time.Now().Add(-300 * time.Millisecond)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	for i := uint32(1); i <= 40; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 1200), peer)
	}

	hp.mu.Lock()
	gotMin := hp.minSRTTMs
	gotLast := hp.lastSRTTMs
	gotState := hp.bbrState
	hp.mu.Unlock()
	if gotMin > wantSRTT+5 || gotLast > wantSRTT+5 {
		t.Fatalf("expected minSRTTMs and lastSRTTMs to drop to ~%dms, got min=%dms last=%dms", wantSRTT, gotMin, gotLast)
	}
	if gotState != bbrStartup {
		t.Fatalf("expected bbrStartup to remain active when SRTT improves, got bbrState=%d", gotState)
	}
}

func TestProbeAcceptHeadroomCapAndCleanRouteBurst(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 214), Port: 40443}
	mc := newFakeAckPacketConn(peer)
	defer mc.Close()
	autoTune := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 600,
		AutoTune:      &autoTune,
		BrutalBurstKB: 64,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	hp := pacer.getPeer(peer).host

	// 1. Clean non-congested route tightens token burst to <= 24 KiB (vs 300 KiB raw burstFor).
	wire600 := 600.0 * 1_000_000.0 / 8.0
	hp.mu.Lock()
	hp.congested = false
	hp.lossEWMA = 0.005
	hp.peerRawLossValid = true
	hp.peerRawLoss = 0.004
	cleanBurst := pacer.hostBurstForLocked(hp, wire600)
	fullBurst := pacer.burstFor(wire600)
	if cleanBurst != 24*1024 {
		hp.mu.Unlock()
		t.Fatalf("expected clean 600M burst clamped to 24 KiB, got %.0f (full=%.0f)", cleanBurst, fullBurst)
	}
	if cleanBurst >= fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected clean burst (%.0f) < full burst (%.0f)", cleanBurst, fullBurst)
	}
	// Lossy route (>= 3%) preserves full configured burstFor.
	hp.lossEWMA = 0.05
	lossyBurst := pacer.hostBurstForLocked(hp, wire600)
	if lossyBurst != fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected lossy route burst %.0f == fullBurst %.0f", lossyBurst, fullBurst)
	}
	// Also test congested clean route preserves full burst.
	hp.lossEWMA = 0.005
	hp.peerRawLoss = 0.004
	hp.congested = true
	if congBurst := pacer.hostBurstForLocked(hp, wire600); congBurst != fullBurst {
		hp.mu.Unlock()
		t.Fatalf("expected congested route burst %.0f == fullBurst %.0f", congBurst, fullBurst)
	}
	hp.mu.Unlock()

	// 2. probe-accept stops ramping when effectiveTargetBps > 1.4 * avgUp.
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	pacer.RegisterKCPSession(peer, sess)

	hp.mu.Lock()
	hp.congested = false
	hp.lossEWMA = 0.003
	hp.peerRawLossValid = false
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.probeSubState = probeUp
	hp.probingUp = true
	hp.probeGain = 1.20
	hp.probeAcceptStreak = 3
	hp.effectiveTargetBps = 917.0 * 1_000_000.0 / 8.0
	hp.knownWireCapBps = 0
	hp.probeMaxBps = 1200.0 * 1_000_000.0 / 8.0
	hp.probeStartAt = time.Now().Add(-800 * time.Millisecond)
	hp.probeUpDelivSum = 163.0 * 1_000_000.0 / 8.0
	hp.probeUpDelivCnt = 1
	hp.probeCruiseDelivEWMA = 130.0 * 1_000_000.0 / 8.0 // JudgeProbe accepts (163 >= 130*1.09)
	hp.minSRTTMs = 166
	hp.lastSRTTMs = 166
	hp.minSRTTAt = time.Now()
	hp.winStart = time.Now().Add(-400 * time.Millisecond)
	hp.winNew = 64
	hp.winAckedSegs.Store(64)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 1, 1200), peer)

	hp.mu.Lock()
	gotEffMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	gotStreak := hp.probeAcceptStreak
	gotSub := hp.probeSubState
	hp.mu.Unlock()
	if gotSub != probeCruise {
		t.Fatalf("expected probeSubState to return to probeCruise, got %d", gotSub)
	}
	if gotEffMbps > 917.5 {
		t.Fatalf("expected probe-accept headroom cap to hold target at 917 Mbps when deliv=163 Mbps, got %.1f Mbps", gotEffMbps)
	}
	if gotStreak != 0 {
		t.Fatalf("expected probeAcceptStreak reset to 0 when headroom-capped, got %d", gotStreak)
	}
}

func TestAdaptiveACKNoDelayAndLowRateQueueBloatGuard(t *testing.T) {
	mc := &stubPacketConn{}
	cfg := config.KCPConfig{
		Mode:          "brutal",
		MTU:           1350,
		DataShards:    10,
		ParityShards:  3,
		BandwidthMbps: 250,
		BrutalMaxLoss: 0.50,
		BrutalBurstKB: 48,
	}
	pacer := WrapBrutalPacketConn(mc, cfg).(*PacedPacketConn)
	defer pacer.Close()
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 40443}
	sess, err := kcp.NewConn2(peer, nil, 10, 3, mc)
	if err != nil {
		t.Fatalf("NewConn2: %v", err)
	}
	defer sess.Close()
	ApplyKCPConfig(sess, cfg)
	pacer.RegisterKCPSession(peer, sess)
	hp := pacer.getPeer(peer).host

	// 1. Starts with immediate ACKs enabled in brutal+auto_tune mode for low web latency.
	hp.mu.Lock()
	if !hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected initial appliedACKNoDelay=true in brutal+auto_tune mode")
	}
	hp.mu.Unlock()

	// 2. Sustained bulk TX (>=512 KB/s) switches to ACK coalescing (false).
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 120, 5, 250_000_000/8, 2*1024*1024, 0.0, 120, 0, 10, false, false)
	hp.mu.Lock()
	if hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected appliedACKNoDelay=false under 2 MB/s bulk TX")
	}
	hp.mu.Unlock()

	// 3. Returning to low interactive TX (<32 KB/s) flips immediately back to true.
	pacer.applyKCPWindowAndInterval(hp, []*kcp.UDPSession{sess}, 120, 5, 250_000_000/8, 16*1024, 0.0, 120, 0, 10, false, false)
	hp.mu.Lock()
	if !hp.appliedACKNoDelay {
		hp.mu.Unlock()
		t.Fatal("expected appliedACKNoDelay=true after returning to 16 KB/s interactive TX")
	}
	hp.mu.Unlock()

	// 4. Low-rate (!continuousFlow, elapsedWin > 1s) SRTT jitter spike in bbrProbeBW
	//    must NOT trigger false queue-bloat collapse down to ~11 Mbps.
	hp.mu.Lock()
	hp.bbrStarted = true
	hp.bbrState = bbrProbeBW
	hp.effectiveTargetBps = 250.0 * 1_000_000.0 / 8.0
	hp.ceilingTargetBps = hp.effectiveTargetBps
	hp.minSRTTMs = 128
	hp.lastSRTTMs = 350
	hp.minSRTTAt = time.Now()
	hp.rttBloatStreak = 3
	hp.winStart = time.Now().Add(-2 * time.Second) // < 16 pkt/s -> !continuousFlow
	hp.winNew = 16
	hp.winWireBytes = 20000
	hp.winAckedSegs.Store(0)
	pacer.updateWireBpsLocked(hp)
	hp.mu.Unlock()

	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 2, 1200), peer)

	hp.mu.Lock()
	gotState := hp.bbrState
	gotTargetMbps := hp.effectiveTargetBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if gotState == bbrDrain || gotTargetMbps < 240.0 {
		t.Fatalf("expected low-rate window to skip queue-bloat drain, got state=%d target=%.1f Mbps", gotState, gotTargetMbps)
	}
}

var _ = kcp.DefaultSnmp
