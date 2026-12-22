package tunnel

import (
	"bytes"
	"context"
	"io"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

func TestLossTrackerBootstrapAnd3SigmaSnap(t *testing.T) {
	var lt lossTracker

	// 1. Unbiased bootstrap: 20 packets with 10% loss (2 lost, 18 delivered).
	for i := 1; i <= 20; i++ {
		if i%10 == 0 {
			lt.Observe(1, 1) // missing 1 before arriving packet
		} else {
			lt.Observe(1, 0)
		}
	}
	if !lt.HasSample() {
		t.Fatal("expected bootstrap sample after >=16 packets")
	}
	if got := lt.Loss(); got < 0.06 || got > 0.14 {
		t.Fatalf("bootstrap loss = %.3f, want ~0.10", got)
	}

	// 2. Stabilize at 0% loss over 128 clean packets.
	for range 128 {
		lt.Observe(1, 0)
	}
	if got := lt.Loss(); got > 0.01 {
		t.Fatalf("expected clean loss ~0.0, got %.3f", got)
	}

	// 3. Sudden 25% step change across 64 packets -> 3-sigma snaps immediately!
	for range 16 {
		lt.Observe(3, 1)
	}
	if got := lt.Loss(); got < 0.20 || got > 0.30 {
		t.Fatalf("expected 3-sigma snap to ~0.25, got %.3f", got)
	}

	// 4. Sudden drop from ~25% back to 0% across 64 clean packets -> snaps back to 0%!
	for range 64 {
		lt.Observe(1, 0)
	}
	if got := lt.Loss(); got > 0.02 {
		t.Fatalf("expected 3-sigma snap back to ~0.0, got %.3f", got)
	}

	// 5. Reorder subtraction reduces recent ring loss count cleanly.
	lt.Observe(1, 3)
	expBefore, lostBefore := lt.Totals()
	lt.SubtractReorder(2)
	expAfter, lostAfter := lt.Totals()
	if expAfter != expBefore || lostAfter != lostBefore-2 {
		t.Fatalf("SubtractReorder totals = (%d,%d), want (%d,%d)", expAfter, lostAfter, expBefore, lostBefore-2)
	}
}

func TestPhaseFateRandomProofAndJudgeProbe(t *testing.T) {
	now := time.Now()
	var pf phaseFate

	// Random 20% loss in both down (low rate) and cruise phases -> proven random loss ~20%.
	pf.Record(phaseDown, 100, 20, now)
	pf.Record(phaseCruise, 100, 19, now)
	loss, proven := pf.RandomLoss(now)
	if !proven || math.Abs(loss-0.19) > 0.02 {
		t.Fatalf("RandomLoss(random 20%%) = (%.3f, %v), want (~0.19, true)", loss, proven)
	}

	// Clean probeUp (20% loss matching baseline) with +15% delivery gain -> accepted!
	pf.Record(phaseUp, 100, 20, now)
	acc, pol := pf.JudgeProbe(1.15, 115, 100, false, now)
	if !acc || pol {
		t.Fatalf("expected clean random-loss probe accepted, got acc=%v pol=%v", acc, pol)
	}

	// Policer probeUp (42% loss vs 20% baseline) with stalled delivery -> rejected as policer!
	pf.ResetProbe()
	pf.Record(phaseUp, 100, 42, now)
	acc, pol = pf.JudgeProbe(1.15, 101, 100, false, now)
	if acc || !pol {
		t.Fatalf("expected policer excess-loss probe rejected, got acc=%v pol=%v", acc, pol)
	}

	// SRTT-inflated probeUp -> rejected (not policer).
	acc, pol = pf.JudgeProbe(1.15, 115, 100, true, now)
	if acc || pol {
		t.Fatalf("expected SRTT-inflated probe rejected as non-policer, got acc=%v pol=%v", acc, pol)
	}

	// Plateau (no extra loss, delivery barely grew) -> rejected (not policer).
	pf.ResetProbe()
	pf.Record(phaseUp, 100, 20, now)
	acc, pol = pf.JudgeProbe(1.20, 102, 100, false, now)
	if acc || pol {
		t.Fatalf("expected plateau probe rejected as non-policer, got acc=%v pol=%v", acc, pol)
	}
}

func TestOOBLossReportCodec(t *testing.T) {
	pkt := encodeLossReportOOB(375, 0x01, 123456, 46296)
	permille, flags, rxExp, rxLost, ok := decodeLossReportOOB(pkt[:])
	if !ok || permille != 375 || flags != 0x01 || rxExp != 123456 || rxLost != 46296 {
		t.Fatalf("decodeLossReportOOB = (%d, %d, %d, %d, %v), want (375, 1, 123456, 46296, true)",
			permille, flags, rxExp, rxLost, ok)
	}
	if _, _, _, _, ok := decodeLossReportOOB(pkt[:10]); ok {
		t.Fatal("expected short OOB report rejected")
	}
	bad := pkt
	bad[0] = 'X'
	if _, _, _, _, ok := decodeLossReportOOB(bad[:]); ok {
		t.Fatal("expected bad-magic OOB report rejected")
	}
}

func TestBBRStartupDoublingOverrunAndResumeMemory(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 120), Port: 40443}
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

	hp := pacer.getPeer(peer).host
	hp.mu.Lock()
	initCapMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	initState := hp.bbrState
	hp.mu.Unlock()
	if initState != bbrStartup || initCapMbps < 15.5 || initCapMbps > 16.5 {
		t.Fatalf("expected initial bbrStartup @16 Mbps, got state=%d cap=%.1f", initState, initCapMbps)
	}

	// Simulate 1 clean bulk Startup window with ACKed delivery -> startupCapBps doubles (>32 Mbps).
	hp.winAckedSegs.Store(60)
	for i := uint32(1); i < 60; i++ {
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, i, 1200), peer)
	}
	hp.mu.Lock()
	hp.winStart = time.Now().Add(-140 * time.Millisecond)
	hp.mu.Unlock()
	_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, 60, 1200), peer)
	hp.mu.Lock()
	doubledMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	hp.mu.Unlock()
	if doubledMbps < 32.0 {
		t.Fatalf("expected Startup doubling >=32 Mbps, got %.1f Mbps", doubledMbps)
	}

	// Simulate 2 consecutive policer-overrun rounds (>25% loss, flat delivery) -> exits Startup to bbrDrain.
	hp.mu.Lock()
	hp.startupBestDeliv = 20.0 * 1_000_000.0 / 8.0
	hp.mu.Unlock()
	sn := uint32(100)
	for round := 0; round < 2; round++ {
		for i := 0; i < 90; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn, 1200), peer)
			sn++
		}
		for i := 0; i < 90; i++ {
			_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 1200), peer)
		}
		hp.mu.Lock()
		hp.winStart = time.Now().Add(-140 * time.Millisecond)
		hp.mu.Unlock()
		_, _ = pacer.WriteTo(makeKCPPkt(true, kcpCmdPush, sn-1, 1200), peer)
	}
	hp.mu.Lock()
	afterState := hp.bbrState
	policerCap := hp.policerCapActive
	overrunRounds := hp.startupOverrunRounds
	capMbps := hp.startupCapBps * 8.0 / 1_000_000.0
	kcpMbps := hp.kcpBucketBps * 8.0 / 1_000_000.0
	lossEWMA := hp.lossEWMA
	hp.mu.Unlock()
	if afterState != bbrDrain || !policerCap {
		t.Fatalf("expected policer-overrun exit to bbrDrain with policerCapActive=true, got state=%d cap=%v overrunRounds=%d startupCap=%.1f kcpBucket=%.1f lossEWMA=%.3f", afterState, policerCap, overrunRounds, capMbps, kcpMbps, lossEWMA)
	}

	// Persistent Careful Resume memory round-trip.
	memPath := filepath.Join(t.TempDir(), "resume.json")
	st := OpenFECMemoryStore(memPath)
	now := time.Now()
	st.UpdatePathResume("203.0.113.50:443", 420, 118, now)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	st2 := OpenFECMemoryStore(memPath)
	bw, rtt, ok := st2.ResolveResume("203.0.113.50:443", now.Add(5*time.Minute))
	if !ok || bw != 420 || rtt != 118 {
		t.Fatalf("ResolveResume fresh = (%d, %d, %v), want (420, 118, true)", bw, rtt, ok)
	}
	if _, _, ok := st2.ResolveResume("203.0.113.50:443", now.Add(45*time.Minute)); ok {
		t.Fatal("expected expired resume entry (>30m) ignored")
	}
}

func TestExtFECK40TailFECAndResumeNegotiationE2E(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.20"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x88},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.20"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	srvCfg, err := config.Parse([]byte(`
mode: server
psk: "ext-fec-k40-psk"
listen_addr: "203.0.113.20:443"
tls:
  enabled: true
  server_names: ["www.microsoft.com"]
kcp:
  mode: brutal
  mtu: 1350
  auto_fec: true
  bandwidth_mbps: 250
`))
	if err != nil {
		t.Fatalf("parse server cfg: %v", err)
	}
	srvFake, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(srvCfg.PSK), Cipher: srvCfg.Cipher,
		TLS: crypto.TLSOptions{Enabled: true, ServerNames: srvCfg.TLS.ServerNames}, VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srvFake.Close()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	tunSrv, err := NewServer(srvFake, srvCfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer tunSrv.Close()
	go func() { _ = tunSrv.Serve(srvCtx) }()

	memPath := filepath.Join(t.TempDir(), "mem.json")
	mem := OpenFECMemoryStore(memPath)
	mem.Update("203.0.113.20:443", 70, 30, true, true, time.Now())
	mem.UpdatePathResume("203.0.113.20:443", 200, 50, time.Now())
	if err := mem.Save(); err != nil {
		t.Fatalf("Save mem: %v", err)
	}

	autoFEC := true
	cliCfg := &config.Config{
		Mode:       "client",
		ServerAddr: "203.0.113.20:443",
		PSK:        srvCfg.PSK,
		Cipher:     srvCfg.Cipher,
		ConnNum:    1,
		TLS:        config.TLSConfig{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		KCP: config.KCPConfig{
			Mode:          "brutal",
			MTU:           1350,
			SndWnd:        2048,
			RcvWnd:        2048,
			DataShards:    10,
			ParityShards:  3,
			AutoFEC:       &autoFEC,
			FECMemoryPath: memPath,
			BandwidthMbps: 250,
		},
	}

	pool, err := NewClientPool(func(ctx context.Context) (*faketcp.ClientConn, error) {
		return faketcp.DialClient(ctx, cliLink, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cliCfg.PSK), Cipher: cliCfg.Cipher,
			TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
			VerifyChecksum: true,
		})
	}, cliCfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()
	pool.SetFECMemoryStore(OpenFECMemoryStore(memPath))

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait for capExtFEC, capTailFEC, and ctrlOpResume negotiation.
	dl := time.Now().Add(2 * time.Second)
	var gotResume int32
	var gotExt, gotTail bool
	for time.Now().Before(dl) {
		tunSrv.paced.peersMu.RLock()
		for _, hp := range tunSrv.paced.hosts {
			hp.mu.Lock()
			gotExt = hp.extFEC.Load()
			gotTail = hp.tailFEC.Load()
			gotResume = hp.resumeMinRTTMs
			hp.mu.Unlock()
		}
		tunSrv.paced.peersMu.RUnlock()
		if gotExt && gotTail && gotResume == 50 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !gotExt || !gotTail || gotResume != 50 {
		t.Fatalf("negotiation incomplete: ext=%v tail=%v resumeMinRTT=%d", gotExt, gotTail, gotResume)
	}

	// Force server to K=40 Tier 7 (95% parity) and drop 35% of downlink packets.
	tunSrv.paced.peersMu.RLock()
	for _, hp := range tunSrv.paced.hosts {
		hp.mu.Lock()
		tunSrv.paced.setActiveFECLocked(hp, 95)
		hp.mu.Unlock()
	}
	tunSrv.paced.peersMu.RUnlock()

	var pktIdx atomic.Uint64
	srvLink.SetDropFunc(func(_ []byte) bool {
		m := pktIdx.Add(1) % 20
		return m == 0 || m == 3 || m == 6 || m == 9 || m == 12 || m == 15 || m == 18
	})

	payload := bytes.Repeat([]byte("PLAN-A-K40-TAIL-FEC-35PCT-RECOVERY-"), 1500) // ~52 KiB
	go func() {
		_, _ = st.Write(payload)
	}()
	echoed := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, echoed); err != nil {
		t.Fatalf("ReadFull under 35%% loss with K=40 Tier 7 failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed payload mismatch under 35% loss")
	}
}
