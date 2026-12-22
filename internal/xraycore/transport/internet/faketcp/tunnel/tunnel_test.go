package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

func setupTunnelPair(t *testing.T, dataShards, parityShards int, dropPercent int) (
	*ClientPool, *Server, *rawlink.MockLink, *rawlink.MockLink, *atomic.Int32, *faketcp.ClientConn, *sync.Mutex, func(),
) {
	t.Helper()
	cliLink, srvLink := rawlink.NewMockPair()

	if dropPercent > 0 {
		// Deterministic evenly-spaced loss (~dropPercent%) rather than dropping a
		// contiguous burst of the very first N packets.
		var cntA, cntB atomic.Uint64
		cliLink.SetDropFunc(func([]byte) bool {
			n := cntA.Add(1)
			return int((n*uint64(dropPercent))%100) < dropPercent
		})
		srvLink.SetDropFunc(func([]byte) bool {
			n := cntB.Add(1)
			return int((n*uint64(dropPercent))%100) < dropPercent
		})
	}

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

	cfg, err := config.Parse([]byte("psk: tunnel-test-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	cfg.KCP.Mode = "fast3"
	cfg.KCP.DataShards = dataShards
	cfg.KCP.ParityShards = parityShards

	srvConn, err := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env:            srvEnv,
		ListenPort:     443,
		PSK:            []byte(cfg.PSK),
		Cipher:         cfg.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}

	// Echo handler on server streams
	srv, err := NewServer(srvConn, cfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()

	mux := faketcp.NewClientMux(cliLink, true)
	var dialCount atomic.Int32
	var lastFake *faketcp.ClientConn
	var lastFakeMu sync.Mutex

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		dialCount.Add(1)
		c, err := faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env:              cliEnv,
			ServerIP:         srvEnv.LocalIP,
			ServerPort:       443,
			PSK:              []byte(cfg.PSK),
			Cipher:           cfg.Cipher,
			VerifyChecksum:   true,
			HandshakeTimeout: 4 * time.Second,
		})
		if err == nil {
			lastFakeMu.Lock()
			lastFake = c
			lastFakeMu.Unlock()
		}
		return c, err
	}, cfg, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}

	cleanup := func() {
		cancel()
		_ = pool.Close()
		_ = srv.Close()
		_ = mux.Close()
		_ = srvLink.Close()
	}

	// Return pointer to lastFake via helper? Instead expose closure via pool dial.
	_ = lastFake
	return pool, srv, cliLink, srvLink, &dialCount, nil, &lastFakeMu, cleanup
}

func TestTunnelOverLossyMockLink(t *testing.T) {
	pool, _, _, _, _, _, _, cleanup := setupTunnelPair(t, 0, 0, 10)
	defer cleanup()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st, err := pool.OpenStream(ctx)
			if err != nil {
				t.Errorf("stream %d OpenStream: %v", id, err)
				return
			}
			defer st.Close()

			payload := make([]byte, 64*1024)
			_, _ = rand.Read(payload)
			payload[0] = 0x01 // valid SOCKS5 subprotocol lead byte (0x02-0x04 are tunnel control/stripe/warm magics)

			errCh := make(chan error, 1)
			go func() {
				_, err := st.Write(payload)
				errCh <- err
			}()

			got := make([]byte, len(payload))
			if _, err := io.ReadFull(st, got); err != nil {
				t.Errorf("stream %d ReadFull: %v", id, err)
				return
			}
			if err := <-errCh; err != nil {
				t.Errorf("stream %d Write: %v", id, err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("stream %d echo mismatch (got[:8]=%x want[:8]=%x)", id, got[:8], payload[:8])
			}
		}(i)
	}
	wg.Wait()
}

func TestTunnelAutoReconnectsOnFakeTCPReset(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer srvLink.Close()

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

	cfg, _ := config.Parse([]byte("psk: reconn-psk\nserver_addr: 203.0.113.10:443\nlisten_addr: 203.0.113.10:443\n"))
	cfg.KCP.Mode = "fast3"

	srvConn, _ := faketcp.ListenServer(srvLink, faketcp.ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
	})
	srv, _ := NewServer(srvConn, cfg, func(stream net.Conn) {
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	mux := faketcp.NewClientMux(cliLink, true)
	defer mux.Close()

	var dialCount atomic.Int32
	var reconnectCount atomic.Int32
	var lastConn atomic.Pointer[faketcp.ClientConn]

	pool, err := NewClientPool(func(dctx context.Context) (*faketcp.ClientConn, error) {
		dialCount.Add(1)
		c, err := faketcp.DialClientOnMux(dctx, mux, faketcp.ClientConfig{
			Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443,
			PSK: []byte(cfg.PSK), Cipher: cfg.Cipher, VerifyChecksum: true,
		})
		if err == nil {
			lastConn.Store(c)
		}
		return c, err
	}, cfg, func() { reconnectCount.Add(1) })
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	// First stream succeeds
	st1, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream 1: %v", err)
	}
	_, _ = st1.Write([]byte("ping1"))
	buf := make([]byte, 16)
	n, err := io.ReadFull(st1, buf[:5])
	if err != nil || string(buf[:n]) != "ping1" {
		t.Fatalf("st1 echo failed: %q %v", buf[:n], err)
	}
	_ = st1.Close()

	// Simulate Fake-TCP reset by closing underlying Fake-TCP conn
	_ = lastConn.Load().Close()
	time.Sleep(50 * time.Millisecond)

	// Next OpenStream must trigger automatic redial on a fresh ephemeral port
	st2, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream 2 after reset: %v", err)
	}
	defer st2.Close()
	_, _ = st2.Write([]byte("ping2"))
	n, err = io.ReadFull(st2, buf[:5])
	if err != nil || string(buf[:n]) != "ping2" {
		t.Fatalf("st2 echo failed: %q %v", buf[:n], err)
	}
	if dialCount.Load() != 2 {
		t.Errorf("dialCount = %d, want 2", dialCount.Load())
	}
	if reconnectCount.Load() != 1 {
		t.Errorf("reconnectCount = %d, want 1", reconnectCount.Load())
	}
}

func TestTunnelWithFECEnabled(t *testing.T) {
	pool, _, _, _, _, _, _, cleanup := setupTunnelPair(t, 4, 2, 15)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	payload[0] = 0x01 // valid SOCKS5 subprotocol lead byte (0x02-0x04 are tunnel control/stripe/warm magics)
	go func() { _, _ = st.Write(payload) }()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull with FEC: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("FEC echo mismatch")
	}
}
