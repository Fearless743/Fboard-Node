package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

func TestFECMemoryStorePersistenceAndDecay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fec-memory.json")
	st := OpenFECMemoryStore(path)
	now := time.Unix(1766000000, 0)

	// Cold start: no memory.
	if _, _, ok := st.ResolveInitial("203.0.113.10:443", now, 60); ok {
		t.Fatal("expected cold start (hasMem=false) for unknown node")
	}

	// Save clean node (0%/5%) and lossy node (40%/20%).
	st.Update("203.0.113.10:443", 0, 5, true, true, now)
	st.Update("203.0.113.20:443", 40, 20, true, true, now)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Reload from disk.
	reloaded := OpenFECMemoryStore(path)

	// 1. Fresh (10m old): exact values returned.
	d, u, ok := reloaded.ResolveInitial("203.0.113.10:443", now.Add(10*time.Minute), 60)
	if !ok || d != 0 || u != 5 {
		t.Fatalf("fresh clean node = (%d, %d, %v), want (0, 5, true)", d, u, ok)
	}
	d, u, ok = reloaded.ResolveInitial("203.0.113.20:443", now.Add(10*time.Minute), 60)
	if !ok || d != 40 || u != 20 {
		t.Fatalf("fresh lossy node = (%d, %d, %v), want (40, 20, true)", d, u, ok)
	}

	// 2. Medium age (2h old): low values get +10% cushion (capped at 20%), high values preserved.
	d, u, ok = reloaded.ResolveInitial("203.0.113.10:443", now.Add(2*time.Hour), 60)
	if !ok || d != 10 || u != 15 {
		t.Fatalf("2h clean node = (%d, %d, %v), want (10, 15, true)", d, u, ok)
	}
	d, u, ok = reloaded.ResolveInitial("203.0.113.20:443", now.Add(2*time.Hour), 60)
	if !ok || d != 40 || u != 20 {
		t.Fatalf("2h lossy node = (%d, %d, %v), want (40, 20, true)", d, u, ok)
	}

	// 3. Stale (48h old): low values get +15% cushion.
	d, u, ok = reloaded.ResolveInitial("203.0.113.10:443", now.Add(48*time.Hour), 60)
	if !ok || d != 15 || u != 20 {
		t.Fatalf("48h clean node = (%d, %d, %v), want (15, 20, true)", d, u, ok)
	}

	// 4. Expired (8d old): treated as cold start.
	if _, _, ok := reloaded.ResolveInitial("203.0.113.10:443", now.Add(8*24*time.Hour), 60); ok {
		t.Fatal("expected expired 8d entry to return hasMem=false")
	}

	// 5. "none" disables persistence cleanly.
	if SharedFECMemoryStore("none") != nil {
		t.Fatal("expected nil store for path='none'")
	}
}

func TestDynamicMultiTierFECScaleUpAndColdFastConverge(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOff := false
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 100,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOff,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	if got := pacer.HostMaxFECPct(peer); got != 60 {
		t.Fatalf("HostMaxFECPct = %d, want 60", got)
	}

	ps := pacer.getPeer(peer)
	hp := ps.host
	now := time.Now()

	// 0. EOF tail-drain window (winNew == 0, 100% retrans ratio) MUST NOT escalate above base 30%!
	hp.mu.Lock()
	hp.winNew = 0
	hp.lossEWMA = 0.98
	chg := pacer.updateAutoFECLocked(hp, now, 1.00, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 0 || hp.activeFECPct.Load() != 30 {
		t.Fatalf("EOF tail-drain (winNew=0) falsely escalated FEC: chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}

	// 1. Sustained 20% bulk loss (2 consecutive bulk windows with winNew >= 32) -> escalates to Tier 1 (40%, 20/8).
	hp.mu.Lock()
	hp.winNew = 128
	hp.lossEWMA = 0.20
	_ = pacer.updateAutoFECLocked(hp, now, 0.20, true, false, true)
	chg = pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.20, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 40 || hp.activeFECPct.Load() != 40 {
		t.Fatalf("expected sustained 20%% bulk loss to escalate to 40%% (20/8), got chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}
	if tier, ds, pr := pacer.tierForFECPct(40, true); tier != 1 || ds != 20 || pr != 8 {
		t.Fatalf("tierForFECPct(40) = (%d, %d, %d), want (1, 20, 8)", tier, ds, pr)
	}

	// 2. Sustained 35% bulk loss (2 consecutive bulk windows) -> escalates to Tier 2 (60%, 20/12).
	hp.mu.Lock()
	hp.winNew = 128
	hp.lossEWMA = 0.35
	_ = pacer.updateAutoFECLocked(hp, now.Add(time.Second), 0.35, true, false, true)
	chg = pacer.updateAutoFECLocked(hp, now.Add(1300*time.Millisecond), 0.35, true, false, true)
	hp.mu.Unlock()
	if chg.newPct != 60 || hp.activeFECPct.Load() != 60 {
		t.Fatalf("expected sustained 35%% bulk loss to escalate to 60%% (20/12), got chg=%+v active=%d", chg, hp.activeFECPct.Load())
	}
	if tier, ds, pr := pacer.tierForFECPct(60, true); tier != 2 || ds != 20 || pr != 12 {
		t.Fatalf("tierForFECPct(60) = (%d, %d, %d), want (2, 20, 12)", tier, ds, pr)
	}

	// Verify fractional dithering on 20/12 at 50% emits exactly 10 of 12 parity shards.
	emitted := 0
	for pIdx := 0; pIdx < 12; pIdx++ {
		if pacer.shouldEmitParityShards(0, pIdx, 50, 20, 12) {
			emitted++
		}
	}
	if emitted != 10 {
		t.Fatalf("50%% dithering on 20/12 emitted %d parity shards, want 10", emitted)
	}

	// 3. Cold-start fast convergence: after 3s clean warmup, steps down -5%/1s.
	pacer.SetHostInitialFECPct(peer, 30, false)
	hp.mu.Lock()
	hp.lossEWMA = 0
	hp.fecFloorPct = 0
	hp.fecFloorUntil = time.Time{}
	t0 := time.Now()
	_ = pacer.updateAutoFECLocked(hp, t0, 0, true, false, true)                      // starts timer
	_ = pacer.updateAutoFECLocked(hp, t0.Add(3*time.Second), 0, true, false, true)   // completes 3s warmup
	chg = pacer.updateAutoFECLocked(hp, t0.Add(4*time.Second), 0, true, false, true) // -5% step
	hp.mu.Unlock()
	if chg.newPct != 25 || chg.reason != "cold-converge" {
		t.Fatalf("cold fast converge step = %+v, want newPct=25 reason=cold-converge", chg)
	}

	// 4. Warm-start from memory immediately sets 0% with zero-compute parity skip.
	if got := pacer.SetHostInitialFECPct(peer, 0, true); got != 0 {
		t.Fatalf("warm-start SetHostInitialFECPct(0) = %d, want 0", got)
	}
	if hp.activeFECPct.Load() != 0 {
		t.Fatalf("activeFECPct = %d, want 0", hp.activeFECPct.Load())
	}
}

func TestDynamicFECNegotiationMemoryAndHighLossE2E(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("192.168.100.10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayIP:     netip.MustParseAddr("192.168.100.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("203.0.113.10"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}

	autoFEC := true
	srvCfg, err := config.Parse([]byte(`
mode: server
psk: "dyn-fec-psk"
listen_addr: "203.0.113.10:443"
tls:
  enabled: true
  server_names: ["www.microsoft.com"]
kcp:
  mode: brutal
  mtu: 1350
  auto_fec: true
  bandwidth_mbps: 100
`))
	if err != nil {
		t.Fatalf("parse server config: %v", err)
	}
	if srvCfg.KCP.DataShards != 10 || srvCfg.KCP.ParityShards != 3 {
		t.Fatalf("auto_fec without explicit shards gave %d/%d, want 10/3", srvCfg.KCP.DataShards, srvCfg.KCP.ParityShards)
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

	// Pre-populate client memory with a remembered clean downlink (0%) and uplink (0%).
	memPath := filepath.Join(t.TempDir(), "fec-mem.json")
	memStore := OpenFECMemoryStore(memPath)
	memStore.Update("203.0.113.10:443", 0, 0, true, true, time.Now())
	if err := memStore.Save(); err != nil {
		t.Fatalf("Save memory: %v", err)
	}

	cliCfg := &config.Config{
		Mode:       "client",
		ServerAddr: "203.0.113.10:443",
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
			BandwidthMbps: 100,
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// Wait briefly for asynchronous ctrlOpFEC/ctrlOpCaps negotiation to complete.
	cliPaced := pool.slots[0].paced
	remoteAddr := pool.slots[0].fakeConn.RemoteAddr()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tunSrv.paced.Stats().ActiveFECPct == 0 && cliPaced.HostMaxFECPct(remoteAddr) == extMaxFECPct {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := tunSrv.paced.Stats().ActiveFECPct; got != 0 {
		t.Fatalf("server did not apply remembered down_fec_pct=0%% via ctrlOpFEC: got %d%%", got)
	}

	// Verify server unlocked extended K=40 95% ceiling for this client.
	if got := cliPaced.HostMaxFECPct(remoteAddr); got != extMaxFECPct {
		t.Fatalf("client HostMaxFECPct = %d, want %d after negotiation", got, extMaxFECPct)
	}

	// Pin the server's active FEC at 0% during this probe so a transient rx-loss
	// sample cannot autonomously bump it before the echo is emitted.
	pinPacerFEC(t, tunSrv.paced, 0)

	// Exchange a small burst at 0% FEC -> server emits 0x03f1 bypass packets and
	// client RX instantaneously observes downPct=0% without waiting for 64 packets!
	ping := []byte("bypass-0x03f1-check")
	if _, err := st.Write(ping); err != nil {
		t.Fatalf("Write ping at 0%% FEC: %v", err)
	}
	pong := make([]byte, len(ping))
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(st, pong); err != nil || !bytes.Equal(pong, ping) {
		t.Fatalf("echo ping at 0%% FEC failed: %q err=%v", pong, err)
	}
	if _, downPct, _, hasDown := cliPaced.HostFECMemorySample(remoteAddr); !hasDown || downPct != 0 {
		t.Fatalf("expected instant 0x03f1 downlink observation (hasDown=%v, downPct=%d), want (true, 0)", hasDown, downPct)
	}

	// Now force server to Tier 2 (60%, 20/12) and inject 25% downlink packet drops!
	pinPacerFEC(t, tunSrv.paced, -1)
	tunSrv.paced.peersMu.RLock()
	for _, hp := range tunSrv.paced.hosts {
		hp.mu.Lock()
		tunSrv.paced.setActiveFECLocked(hp, 60)
		hp.mu.Unlock()
	}
	tunSrv.paced.peersMu.RUnlock()

	var pktIdx atomic.Uint64
	srvLink.SetDropFunc(func(_ []byte) bool {
		// Drop 1 out of every 4 packets (25% loss) on server->client path.
		return pktIdx.Add(1)%4 == 0
	})

	payload := bytes.Repeat([]byte("DYNAMIC-FEC-TIER2-20-12-RECOVERY-"), 1024) // ~33 KiB
	go func() {
		_, _ = st.Write(payload)
	}()
	echoed := make([]byte, len(payload))
	_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.ReadFull(st, echoed); err != nil {
		t.Fatalf("ReadFull under 25%% loss with Tier 2 (20/12) FEC failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("echoed payload mismatch under 25% loss")
	}

	// Verify client RX observer noticed downlink FEC activity and FlushFECMemory saves it cleanly.
	if err := pool.FlushFECMemory(); err != nil {
		t.Fatalf("FlushFECMemory: %v", err)
	}
}

func TestFECProbeRollbackOnColdStartPolicer(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 250, // Over-configured above a 200 Mbps bufferless hard policer
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 42), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	const mbps = 1_000_000.0 / 8.0
	now := time.Now()
	floorBps := overloadFloorMbps * mbps

	// Simulate cold-start hitting a 200 Mbps bufferless hard policer (srttInflated=false, hasCleanBaseline=false):
	// At 30% FEC, wireBps ~ 351 Mbps -> policer passes ~200 Mbps wire -> ~148 Mbps goodput & ~25% post-FEC loss.
	hp.mu.Lock()
	hp.winNew = 256
	hp.lossEWMA = 0.25
	hp.deliveryEWMA = 148 * mbps
	pacer.updateWireBpsLocked(hp)
	preWire := hp.wireBps

	// 2 consecutive bulk windows escalate FEC from 30% -> 50% (20/12).
	_ = pacer.updateAutoFECLocked(hp, now, 0.25, true, false, true)
	chg := pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.25, true, false, true)
	if chg.newPct != 50 {
		hp.mu.Unlock()
		t.Fatalf("expected initial escalation 30%%->50%%, got %+v", chg)
	}
	pacer.armFECProbeLocked(hp, now.Add(300*time.Millisecond), chg.oldPct, preWire, 0.25, 148*mbps)
	pacer.updateWireBpsLocked(hp)

	// While probe is active, further escalation (50%->60%) must be suppressed.
	hp.lossEWMA = 0.40
	if stacked := pacer.updateAutoFECLocked(hp, now.Add(400*time.Millisecond), 0.40, true, false, true); stacked.newPct != 0 {
		hp.mu.Unlock()
		t.Fatalf("expected escalation to pause while FEC probe is pending, got %+v", stacked)
	}

	// Post-settle window 1: delivery DROPPED (148 -> 115 Mbps) and loss WORSENED (25% -> 38%) under policer.
	hp.deliveryEWMA = 128 * mbps
	rbFEC1, rbTune1 := pacer.verifyFECProbeLocked(hp, now.Add(700*time.Millisecond), 0.38, 115*mbps, 260*mbps, true, floorBps, false)
	if rbFEC1.reason != "" || rbTune1.reason != "" {
		hp.mu.Unlock()
		t.Fatalf("expected rollback to wait for 2 consecutive failing windows, fired early: %+v %+v", rbFEC1, rbTune1)
	}

	// Post-settle window 2: confirms bufferless hard policer -> immediate rollback + wire cap lock!
	hp.deliveryEWMA = 120 * mbps
	rbFEC2, rbTune2 := pacer.verifyFECProbeLocked(hp, now.Add(1000*time.Millisecond), 0.40, 112*mbps, 260*mbps, true, floorBps, false)
	gotFEC := hp.activeFECPct.Load()
	gotWireMbps := hp.wireBps / mbps
	gotCapMbps := hp.knownWireCapBps / mbps
	gotTargetMbps := hp.effectiveTargetBps / mbps
	// Verify temporary policer cap blocks immediate re-escalation above 20%.
	hp.lossEWMA = 0.35
	_ = pacer.updateAutoFECLocked(hp, now.Add(1500*time.Millisecond), 0.35, true, false, true)
	reEsc := pacer.updateAutoFECLocked(hp, now.Add(1800*time.Millisecond), 0.35, true, false, true)
	hp.mu.Unlock()

	if rbFEC2.reason != "policer-rollback" || gotFEC != 20 {
		t.Fatalf("expected policer-rollback to 20%% FEC, got rbFEC=%+v active=%d", rbFEC2, gotFEC)
	}
	if rbTune2.reason != "policer-rollback" {
		t.Fatalf("expected auto-tune policer-rollback, got %+v", rbTune2)
	}
	if gotCapMbps <= 100 || gotCapMbps >= 200 {
		t.Fatalf("learned knownWireCapBps = %.1f Mbps, want strictly below 200 Mbps policer (100..200)", gotCapMbps)
	}
	if gotWireMbps > gotCapMbps+0.5 || gotWireMbps >= 200 {
		t.Fatalf("post-rollback wireBps = %.1f Mbps must be clamped <= knownWireCapBps (%.1f Mbps) and < 200 Mbps", gotWireMbps, gotCapMbps)
	}
	if gotTargetMbps >= 200 {
		t.Fatalf("post-rollback effectiveTargetBps = %.1f Mbps, expected < 200 Mbps", gotTargetMbps)
	}
	if reEsc.newPct > 20 {
		t.Fatalf("re-escalation above policer cap 20%% should be blocked during cooldown, got %+v", reEsc)
	}
}

func TestFECProbePassesOnGenuineRandomLoss(t *testing.T) {
	stub := &stubPacketConn{}
	autoTuneOn := true
	cfg := config.KCPConfig{
		Mode:          "brutal",
		BandwidthMbps: 250,
		DataShards:    10,
		ParityShards:  3,
		AutoTune:      &autoTuneOn,
	}
	pacer := WrapBrutalPacketConn(stub, cfg).(*PacedPacketConn)
	defer pacer.Close()

	peer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 43), Port: 443}
	pacer.EnableHostDynamicFEC(peer)
	hp := pacer.getPeer(peer).host

	const mbps = 1_000_000.0 / 8.0
	now := time.Now()
	floorBps := overloadFloorMbps * mbps

	// Genuine 22% random loss on a 600 Mbps link (no policer):
	// Escalate 30% -> 40% (20/8), then parity drops residual loss from 22% -> 7% and lifts goodput 140 -> 195 Mbps.
	hp.mu.Lock()
	hp.winNew = 256
	hp.lossEWMA = 0.22
	hp.deliveryEWMA = 140 * mbps
	pacer.updateWireBpsLocked(hp)
	preWire := hp.wireBps

	_ = pacer.updateAutoFECLocked(hp, now, 0.22, true, false, true)
	chg := pacer.updateAutoFECLocked(hp, now.Add(300*time.Millisecond), 0.22, true, false, true)
	if chg.newPct != 40 {
		hp.mu.Unlock()
		t.Fatalf("expected escalation 30%%->40%%, got %+v", chg)
	}
	pacer.armFECProbeLocked(hp, now.Add(300*time.Millisecond), chg.oldPct, preWire, 0.22, 140*mbps)
	pacer.updateWireBpsLocked(hp)

	// Post-settle window: RS 20/8 recovers packets -> loss drops sharply and goodput rises!
	rbFEC, rbTune := pacer.verifyFECProbeLocked(hp, now.Add(700*time.Millisecond), 0.07, 195*mbps, 250*mbps, true, floorBps, false)
	probeActive := hp.fecProbeActive
	gotFEC := hp.activeFECPct.Load()
	gotCap := hp.knownWireCapBps
	gotTargetMbps := hp.effectiveTargetBps / mbps
	hp.mu.Unlock()

	if rbFEC.reason != "" || rbTune.reason != "" {
		t.Fatalf("genuine random loss must NOT trigger rollback, got rbFEC=%+v rbTune=%+v", rbFEC, rbTune)
	}
	if probeActive {
		t.Fatal("expected fecProbeActive to clear immediately after delivery/loss improved")
	}
	if gotFEC != 40 || gotCap != 0 || gotTargetMbps != 250 {
		t.Fatalf("unexpected state after passing probe: fec=%d cap=%.1f target=%.1f", gotFEC, gotCap, gotTargetMbps)
	}
}
