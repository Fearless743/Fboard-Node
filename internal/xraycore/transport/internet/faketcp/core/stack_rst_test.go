package faketcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

func TestRFC5961RSTChallengeACKAndExactReset(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Exchange one packet to settle rcvNxt/sndNxt.
	if _, err := cli.WriteTo([]byte("ping"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("srv.ReadFrom: %q %v", buf[:n], err)
	}
	if _, err := srv.WriteTo([]byte("pong"), from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("cli.ReadFrom: %q %v", buf[:n], err)
	}

	curRcvNxt := cli.rcvNxtAtomic.Load()
	var challengeAcks atomic.Int32
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && pf.Flags == packet.FlagACK && len(pf.Payload) == 0 && pf.Ack == curRcvNxt {
			challengeAcks.Add(1)
		}
	})

	srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, cli.localPort)
	var rstFrame [packet.MaxFrameSize]byte

	// 1. Inject in-window non-exact RST (seq = rcvNxt + 100) -> MUST NOT close, MUST send Challenge ACK.
	rn := srvTpl.BuildRST(rstFrame[:], curRcvNxt+100, 0, 10)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)

	select {
	case <-cli.Done():
		t.Fatal("in-window non-exact RST must NOT close ClientConn (RFC 5961)")
	default:
	}
	if challengeAcks.Load() != 1 {
		t.Errorf("challengeAcks = %d, want 1", challengeAcks.Load())
	}

	// 2. Burst of 10 spoofed in-window RSTs -> rate-limited Challenge ACK, connection stays alive.
	for i := uint32(1); i <= 10; i++ {
		rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt+200+i*10, 0, uint16(10+i))
		cliLink.Inject(rstFrame[:rn])
	}
	time.Sleep(15 * time.Millisecond)
	select {
	case <-cli.Done():
		t.Fatal("burst of non-exact RSTs must NOT close ClientConn")
	default:
	}
	if got := challengeAcks.Load(); got > 2 {
		t.Errorf("challenge ACK rate limit ineffective: got %d ACKs for 10 immediate RSTs", got)
	}

	// 3. Out-of-window RST -> silently dropped (no additional Challenge ACK).
	before := challengeAcks.Load()
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt+cli.winTrack.windowBytes()+4096, 0, 50)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)
	if challengeAcks.Load() != before {
		t.Errorf("out-of-window RST should not trigger Challenge ACK")
	}

	// Verify data still flows cleanly.
	if _, err := cli.WriteTo([]byte("after-spoofed-rsts"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo after spoofed RSTs: %v", err)
	}
	n, _, err = srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "after-spoofed-rsts" {
		t.Fatalf("expected after-spoofed-rsts, got %q %v", buf[:n], err)
	}

	// 4. Exact RST (seq == rcvNxt) -> MUST close immediately.
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt, 0, 99)
	cliLink.Inject(rstFrame[:rn])
	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("exact RST (seq == rcvNxt) did not close ClientConn")
	}
}

func TestRFC5961SYNSentRSTValidation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	initC := uint32(0x12345678)
	var sawSYN atomic.Bool
	var clientPort atomic.Uint32
	srvLink.SetOnWrite(nil)

	// Respond to SYN: first inject a forged RST with wrong ACK (must be ignored),
	// then inject a genuine RST|ACK with ack == isnC+1 (must abort DialClient).
	go func() {
		var pf packet.ParsedFrame
		for {
			raw, err := srvLink.ZeroCopyReadPacketData()
			if err != nil {
				return
			}
			if packet.ParseFrame(raw, true, &pf) != nil || pf.Flags != packet.FlagSYN {
				continue
			}
			if sawSYN.Swap(true) {
				continue
			}
			clientPort.Store(uint32(pf.SrcPort))
			tpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, pf.SrcPort)
			var frame [packet.MaxFrameSize]byte

			// Spoofed RST with wrong ACK -> must be ignored.
			n := tpl.BuildRST(frame[:], 777, initC+99, 1)
			cliLink.Inject(frame[:n])
			time.Sleep(40 * time.Millisecond)

			// Valid RFC 5961 SYN-SENT RST|ACK with ack == isnC+1 -> aborts dial.
			n = tpl.BuildRST(frame[:], 778, initC+1, 2)
			cliLink.Inject(frame[:n])
			return
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"),
		VerifyChecksum: true, InitialSeq: &initC, HandshakeTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected DialClient to fail on valid SYN-SENT RST|ACK")
	}
	if time.Since(start) < 35*time.Millisecond {
		t.Errorf("DialClient aborted too early (%v); spoofed RST with wrong ACK may have been accepted", time.Since(start))
	}
	if time.Since(start) > time.Second {
		t.Errorf("DialClient timed out instead of aborting on valid SYN-SENT RST|ACK (%v)", time.Since(start))
	}
}

func TestOSStackHeaderRealismV4AndV6(t *testing.T) {
	for _, tc := range []struct {
		name        string
		isV6        bool
		fingerprint string
		wantTTL     uint8
		wantScale   int8
		wantSYNWin  uint16
	}{
		{"v4-chrome-windows", false, "chrome", 128, 8, packet.LinuxSYNWindowV4},
		{"v4-safari-darwin", false, "safari", 64, 6, 65535},
		{"v6-chrome-windows", true, "chrome", 128, 8, packet.LinuxSYNWindowV6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliLink, srvLink := rawlink.NewMockPair()
			defer cliLink.Close()
			defer srvLink.Close()

			var cliEnv, srvEnv rawlink.NetEnv
			if tc.isV6 {
				cliEnv, srvEnv = testEnvsV6()
			} else {
				cliEnv, srvEnv = testEnvs()
			}

			var mu sync.Mutex
			var synRaw, synAckRaw []byte
			cliLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == packet.FlagSYN {
					mu.Lock()
					if synRaw == nil {
						synRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})
			srvLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == (packet.FlagSYN|packet.FlagACK) {
					mu.Lock()
					if synAckRaw == nil {
						synAckRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})

			srv, err := ListenServer(srvLink, ServerConfig{
				Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("ListenServer: %v", err)
			}
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cli, err := DialClient(ctx, cliLink, ClientConfig{
				Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"),
				TLS:            crypto.TLSOptions{Fingerprint: tc.fingerprint},
				VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("DialClient: %v", err)
			}
			defer cli.Close()

			mu.Lock()
			cSYN := synRaw
			sSYNACK := synAckRaw
			mu.Unlock()
			if len(cSYN) == 0 || len(sSYNACK) == 0 {
				t.Fatalf("missing SYN (%dB) or SYN-ACK (%dB)", len(cSYN), len(sSYNACK))
			}

			// Verify client SYN TTL, window, and options.
			var cParsed, sParsed packet.ParsedFrame
			if err := packet.ParseFrame(cSYN, true, &cParsed); err != nil {
				t.Fatalf("ParseFrame(SYN): %v", err)
			}
			var gotClientTTL uint8
			if tc.isV6 {
				gotClientTTL = cSYN[21]
			} else {
				gotClientTTL = cSYN[22]
			}
			if gotClientTTL != tc.wantTTL {
				t.Errorf("client SYN TTL = %d, want %d", gotClientTTL, tc.wantTTL)
			}
			if cParsed.Window != tc.wantSYNWin {
				t.Errorf("client SYN Window = %d, want %d", cParsed.Window, tc.wantSYNWin)
			}
			cOffer := packet.ParseTCPOptions(cParsed.Options)
			if cOffer.Scale != tc.wantScale || !cOffer.SACK {
				t.Errorf("client SYN offer = %+v, want Scale=%d SACK=true", cOffer, tc.wantScale)
			}

			// Verify server SYN-ACK Linux fingerprint: TTL=64, IPv4 ID=0, Linux window & option order.
			if err := packet.ParseFrame(sSYNACK, true, &sParsed); err != nil {
				t.Fatalf("ParseFrame(SYN-ACK): %v", err)
			}
			var gotSrvTTL uint8
			if tc.isV6 {
				gotSrvTTL = sSYNACK[21]
				if sParsed.Window != packet.LinuxSYNWindowV6 {
					t.Errorf("server IPv6 SYN-ACK window = %d, want %d", sParsed.Window, packet.LinuxSYNWindowV6)
				}
			} else {
				gotSrvTTL = sSYNACK[22]
				ipID := binary.BigEndian.Uint16(sSYNACK[18:20])
				if ipID != 0 {
					t.Errorf("server IPv4 SYN-ACK IP ID = %d, want 0 (Linux kernel behavior)", ipID)
				}
				if sParsed.Window != packet.LinuxSYNWindowV4 {
					t.Errorf("server IPv4 SYN-ACK window = %d, want %d", sParsed.Window, packet.LinuxSYNWindowV4)
				}
			}
			if gotSrvTTL != 64 {
				t.Errorf("server SYN-ACK TTL = %d, want 64", gotSrvTTL)
			}
			sOffer := packet.ParseTCPOptions(sParsed.Options)
			if sOffer.Scale != 7 || !sOffer.SACK {
				t.Errorf("server SYN-ACK offer = %+v, want Scale=7 SACK=true", sOffer)
			}
			// Verify Linux SYN-ACK options order: MSS (4B), NOP,NOP,SACKPerm (4B), NOP,WScale (4B)
			if len(sParsed.Options) != 12 || sParsed.Options[0] != 2 || sParsed.Options[6] != 4 || sParsed.Options[9] != 3 {
				t.Errorf("server SYN-ACK options not in Linux order: %x", sParsed.Options)
			}
		})
	}
}

func TestServerSYNACKEchoesOnlyOfferedOptions(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Send a bare SYN with ONLY MSS (no SACK, no WScale).
	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 43210, 443)
	var synBuf [packet.MaxFrameSize]byte
	mssOnly := []byte{0x02, 0x04, 0x05, 0xB4}
	n := tpl.BuildSYNWithOpts(synBuf[:], 1000, 64240, mssOnly, 1)
	if err := cliLink.WritePacketData(synBuf[:n]); err != nil {
		t.Fatalf("WritePacketData: %v", err)
	}

	raw, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	var pf packet.ParsedFrame
	if err := packet.ParseFrame(raw, true, &pf); err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	offer := packet.ParseTCPOptions(pf.Options)
	if offer.MSS != 1460 || offer.SACK || offer.Scale != -1 {
		t.Errorf("server SYN-ACK should echo only MSS, got %+v (raw opts=%x)", offer, pf.Options)
	}
}

func TestTCPWindowAutoTuningGrowth(t *testing.T) {
	var wt tcpWindowTracker
	wt.init(64128, 3<<20, 7)

	initialBytes := wt.windowBytes()
	if initialBytes != 64128 {
		t.Fatalf("initial windowBytes = %d, want 64128", initialBytes)
	}
	w0 := wt.advertise(0, 1024, 0)
	if w0 == 0 || w0 > 600 {
		t.Fatalf("initial scaled window = %d, want ~501", w0)
	}

	// Simulate receiving 2 MiB of data -> window should auto-tune smoothly up to 3 MiB.
	for i := 0; i < 1600; i++ {
		wt.onRecv(1350)
	}
	if got := wt.windowBytes(); got != 3<<20 {
		t.Errorf("auto-tuned windowBytes = %d, want %d", got, 3<<20)
	}
	w1 := wt.advertise(0, 1024, 1000)
	if w1 <= w0 {
		t.Errorf("expected scaled window to grow: w0=%d, w1=%d", w0, w1)
	}

	// Without peer WScale, window must clamp to <= 65535.
	var noScale tcpWindowTracker
	noScale.init(262656, 16<<20, 8)
	noScale.setNegotiatedScale(8, -1)
	if noScale.windowBytes() > 65535 {
		t.Errorf("unscaled windowBytes = %d, want <= 65535", noScale.windowBytes())
	}
}

func TestTLSFlightProfileEndToEnd(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	srv.SetTLSFlights([]crypto.TLSFlightProfile{{
		CipherSuite: 0x1301,
		HasCCS:      true,
		RecordSizes: []int{888, 1234, 567},
	}})
	if srv.TLSFlightCount() != 1 {
		t.Fatalf("TLSFlightCount = %d, want 1", srv.TLSFlightCount())
	}

	var mu sync.Mutex
	var authSegs [][]byte
	srvLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 {
			mu.Lock()
			if len(authSegs) < 4 {
				authSegs = append(authSegs, append([]byte(nil), pf.Payload...))
			}
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Verify bidirectional data flows cleanly after sampled TLS handshake.
	msg := bytes.Repeat([]byte{0x77}, 1024)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("srv.ReadFrom mismatch: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("cli.ReadFrom mismatch: n=%d err=%v", n, err)
	}

	// Verify ServerHello flight carried our exact sampled record lengths [888, 1234, 567].
	mu.Lock()
	var full bytes.Buffer
	for _, s := range authSegs {
		full.Write(s)
	}
	mu.Unlock()
	raw := full.Bytes()
	var appLens []int
	for len(raw) >= 5 && len(appLens) < 3 {
		rt := raw[0]
		rl := int(binary.BigEndian.Uint16(raw[3:5]))
		if 5+rl > len(raw) {
			break
		}
		if rt == crypto.TLSRecordAppData {
			appLens = append(appLens, rl)
		}
		raw = raw[5+rl:]
	}
	want := []int{888, 1234, 567}
	if len(appLens) != len(want) || appLens[0] != want[0] || appLens[1] != want[1] || appLens[2] != want[2] {
		t.Errorf("observed AppData record lengths = %v, want %v", appLens, want)
	}
}
