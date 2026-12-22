package faketcp

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	core "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	kcpcfg "github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/tunnel"
)

func TestTunnelStreamWrapConn(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()

	cliEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("10.0.0.2"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01},
		GatewayIP:     netip.MustParseAddr("10.0.0.1"),
		GatewayMAC:    [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02},
	}
	srvEnv := rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("10.0.0.1"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02},
	}
	const port = uint16(40443)

	cfgServer := &kcpcfg.Config{
		PSK:        "test-psk",
		Cipher:     "aes-256-gcm",
		Mode:       "server",
		ListenAddr: "[::]:40443",
		KCP:        kcpcfg.KCPConfig{Mode: "fast2", MTU: 1350, SndWnd: 2048, RcvWnd: 2048},
	}
	cfgServer.SkipInboundCheck = true
	cfgServer.ApplyDefaults()
	if err := cfgServer.Validate("server"); err != nil {
		t.Fatalf("server config: %v", err)
	}

	srvConn, err := core.ListenServer(srvLink, core.ServerConfig{
		Env:            srvEnv,
		ListenPort:     port,
		PSK:            []byte(cfgServer.PSK),
		Cipher:         cfgServer.Cipher,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srvConn.Close()

	gotConn := make(chan net.Conn, 1)
	tunSrv, err := tunnel.NewServer(srvConn, cfgServer, func(stream net.Conn) {
		gotConn <- wrapStreamConn(stream, srvEnv.LocalIP, int(port))
	})
	if err != nil {
		t.Fatalf("tunnel.NewServer: %v", err)
	}
	defer tunSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _ = tunSrv.Serve(ctx) }()

	cfgClient := &kcpcfg.Config{
		PSK:        "test-psk",
		Cipher:     "aes-256-gcm",
		Mode:       "client",
		ServerAddr: "10.0.0.1:40443",
		KCP:        kcpcfg.KCPConfig{Mode: "fast2", MTU: 1350, SndWnd: 2048, RcvWnd: 2048},
	}
	cfgClient.SkipInboundCheck = true
	cfgClient.ApplyDefaults()
	if err := cfgClient.Validate("client"); err != nil {
		t.Fatalf("client config: %v", err)
	}

	mux := core.NewClientMux(cliLink, true)
	defer mux.Close()
	pool, err := tunnel.NewClientPool(func(dctx context.Context) (*core.ClientConn, error) {
		return core.DialClientOnMux(dctx, mux, core.ClientConfig{
			Env:            cliEnv,
			ServerIP:       srvEnv.LocalIP,
			ServerPort:     port,
			PSK:            []byte(cfgClient.PSK),
			Cipher:         cfgClient.Cipher,
			TLS:            crypto.TLSOptions{Cipher: cfgClient.Cipher},
			VerifyChecksum: true,
		})
	}, cfgClient, nil)
	if err != nil {
		t.Fatalf("NewClientPool: %v", err)
	}
	defer pool.Close()

	clientStream, err := pool.OpenStream(ctx)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer clientStream.Close()

	// The tunnel server dispatches a stream only after its first byte arrives
	// (the first byte is preserved via prefixConn for the handler).
	payload := []byte("hello-over-faketcp")
	if _, err := clientStream.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}

	var serverStream net.Conn
	select {
	case serverStream = <-gotConn:
	case <-ctx.Done():
		t.Fatal("timed out waiting for server stream")
	}
	defer serverStream.Close()

	if _, ok := serverStream.LocalAddr().(*net.TCPAddr); !ok {
		t.Fatalf("server LocalAddr = %T, want *net.TCPAddr", serverStream.LocalAddr())
	}
	if _, ok := serverStream.RemoteAddr().(*net.TCPAddr); !ok {
		t.Fatalf("server RemoteAddr = %T, want *net.TCPAddr", serverStream.RemoteAddr())
	}

	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(serverStream, buf); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("payload = %q, want %q", buf, payload)
	}

	reply := []byte("world")
	if _, err := serverStream.Write(reply); err != nil {
		t.Fatalf("server write: %v", err)
	}
	rbuf := make([]byte, len(reply))
	if _, err := io.ReadFull(clientStream, rbuf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(rbuf) != string(reply) {
		t.Fatalf("reply = %q, want %q", rbuf, reply)
	}
}
