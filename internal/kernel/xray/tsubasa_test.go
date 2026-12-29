package xray

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/fearless743/fboard-node/internal/kernel"
	"github.com/fearless743/fboard-node/internal/model"
	"github.com/fearless743/fboard-node/internal/panel"
	tcrypto "github.com/fearless743/fboard-node/internal/tsubasa/crypto"
	"github.com/fearless743/fboard-node/internal/tsubasa/relay"
)

func tsubasaTestNode() *model.NodeSpec {
	return &model.NodeSpec{
		Protocol:          "tsubasa",
		ListenIP:          "127.0.0.1",
		ServerPort:        15300,
		TsubasaMode:       "server",
		TsubasaUpstream:   "127.0.0.1:51820",
		TsubasaTransport:  "udp",
		TsubasaMTU:        1452,
		TsubasaWindow:     "auto",
		TsubasaPolicy:     "auto",
		TsubasaObfs:       true,
		TsubasaObfsPrefix: "tls",
		TsubasaLook:       "none",
		TsubasaFEC:        true,
		TsubasaFECGen:     16,
		TsubasaFECTarget:  0.001,
		TsubasaHARQ:       true,
		TsubasaReorder:    true,
		TsubasaIdleSecs:   120,
		TsubasaWorkers:    1,
	}
}

func TestTsubasaBuildRelayConfig(t *testing.T) {
	nc := tsubasaTestNode()
	nc.TsubasaTransport = "auto"
	nc.TsubasaLook = "quic"
	nc.TsubasaLookSite = "www.example.org:443"
	users := []model.UserSpec{
		{ID: 2, UUID: "cred-two"},
		{ID: 1, UUID: "cred-one"},
	}

	cfg, err := buildTsubasaRelayConfig(nc, users)
	if err != nil {
		t.Fatalf("buildTsubasaRelayConfig: %v", err)
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("peers = %d, want 2", len(cfg.Peers))
	}
	if cfg.Peers[0].Name != "1" || cfg.Peers[1].Name != "2" {
		t.Fatalf("peer names = %q/%q, want sorted user IDs", cfg.Peers[0].Name, cfg.Peers[1].Name)
	}
	if len(cfg.Peers[0].PSK) != tcrypto.PSKSize || len(cfg.Peers[1].PSK) != tcrypto.PSKSize {
		t.Fatalf("bad PSK sizes: %d/%d", len(cfg.Peers[0].PSK), len(cfg.Peers[1].PSK))
	}
	if cfg.Look != "quic" || cfg.LookTarget != "www.example.org:443" {
		t.Fatalf("look = %q target = %q", cfg.Look, cfg.LookTarget)
	}
	if cfg.Obfs {
		t.Fatal("look=quic must disable obfs")
	}
	if cfg.Transport != "auto" || !cfg.FEC.Enabled || cfg.FEC.MaxGen != 16 {
		t.Fatalf("unexpected config: transport=%q fec=%+v", cfg.Transport, cfg.FEC)
	}
}

func TestTsubasaBuildRelayConfigZeroUsers(t *testing.T) {
	cfg, err := buildTsubasaRelayConfig(tsubasaTestNode(), nil)
	if err != nil {
		t.Fatalf("zero users should build an idle-safe config: %v", err)
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].Refuse == "" {
		t.Fatalf("want one refusing dummy peer, got %+v", cfg.Peers)
	}
}

func TestTsubasaValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.NodeSpec)
		wantOK bool
	}{
		{"server-ok", func(n *model.NodeSpec) {}, true},
		{"tun-ok", func(n *model.NodeSpec) { n.TsubasaMode = "tun"; n.TsubasaTunAddr = "10.9.0.1/24" }, true},
		{"server-missing-upstream", func(n *model.NodeSpec) { n.TsubasaUpstream = "" }, false},
		{"tun-auto-transport", func(n *model.NodeSpec) {
			n.TsubasaMode = "tun"
			n.TsubasaTransport = "auto"
			n.TsubasaTunAddr = "10.9.0.1/24"
		}, false},
		{"tun-bad-addr", func(n *model.NodeSpec) { n.TsubasaMode = "tun"; n.TsubasaTunAddr = "not-a-cidr" }, false},
		{"bad-transport", func(n *model.NodeSpec) { n.TsubasaTransport = "kcp" }, false},
		{"look-missing-site", func(n *model.NodeSpec) { n.TsubasaLook = "quic" }, false},
		{"look-ok", func(n *model.NodeSpec) { n.TsubasaLook = "quic"; n.TsubasaLookSite = "example.org:443" }, true},
		{"fec-min-too-big", func(n *model.NodeSpec) { n.TsubasaFECGen = 8; n.TsubasaFECMin = 9 }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nc := tsubasaTestNode()
			tc.mutate(nc)
			err := model.ValidateNodeSpec(nc, modelKernelConfig())
			if tc.wantOK && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestTsubasaPanelRoundTrip(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:              "tsubasa",
		ListenIP:              "0.0.0.0",
		ServerPort:            15300,
		TsubasaMode:           "tun",
		TsubasaTransport:      "faketcp",
		TsubasaTunAddr:        "10.9.0.1/24",
		TsubasaFEC:            true,
		TsubasaObfs:           true,
		TsubasaObfsPrefix:     "tls",
		TsubasaReorder:        true,
		TsubasaGateway:        true,
		TsubasaMulti:          true,
		TsubasaClientToClient: true,
	}
	spec := model.NodeSpecFromPanel(nc)
	if spec.TsubasaMode != "tun" || spec.TsubasaTransport != "faketcp" || !spec.TsubasaGateway {
		t.Fatalf("NodeSpecFromPanel lost tsubasa fields: %+v", spec)
	}
	back := spec.ToPanel()
	if back.TsubasaMode != "tun" || back.TsubasaTunAddr != "10.9.0.1/24" || !back.TsubasaMulti || !back.TsubasaClientToClient {
		t.Fatalf("ToPanel lost tsubasa fields: %+v", back)
	}
}

func TestTsubasaRuntimeServerModeForwardsAndCountsPerUser(t *testing.T) {
	echo := startTsubasaTestEcho(t)
	port := freeTsubasaUDPPort(t)
	nc := tsubasaTestNode()
	nc.ServerPort = port
	nc.TsubasaUpstream = echo.String()
	nc.TsubasaIdleSecs = 30

	credential := "tb_testcredential_for_tsubasa_runtime"
	rc, err := buildTsubasaRelayConfig(nc, []model.UserSpec{{ID: 7, UUID: credential}})
	if err != nil {
		t.Fatalf("build config: %v", err)
	}
	rt, err := startTsubasaRuntime(nc, rc)
	if err != nil {
		t.Fatalf("start runtime: %v", err)
	}
	defer rt.stop()

	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	pol, _ := relay.ParsePolicy("auto")
	ccfg := relay.Config{
		PSK:        tcrypto.DerivePSK(credential),
		MaxWire:    1452,
		Policy:     pol,
		Obfs:       true,
		ObfsPrefix: "tls",
		Reorder:    true,
	}
	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	cli := relay.NewClient(local, srvAddr, ccfg, time.Second)
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()
	go func() { _ = cli.Start(cliCtx) }()

	app, err := net.DialUDP("udp", nil, local.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	payload := []byte("hello-tsubasa")
	got := make([]byte, 0)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, _ = app.Write(payload)
		_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 256)
		if n, err := app.Read(buf); err == nil {
			got = append([]byte(nil), buf[:n]...)
			break
		}
	}
	if string(got) != string(payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}

	var traffic map[int][2]int64
	var alive map[int]map[string]bool
	var conns int
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		traffic, alive, conns = rt.snapshot()
		if tr := traffic[7]; tr[0] >= int64(len(payload)) && tr[1] >= int64(len(payload)) && conns > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if tr := traffic[7]; tr[0] < int64(len(payload)) || tr[1] < int64(len(payload)) {
		t.Fatalf("traffic = %+v, want both >= %d", tr, len(payload))
	}
	if conns == 0 || !alive[7]["127.0.0.1"] {
		t.Fatalf("online conns=%d alive=%+v, want user 7 from 127.0.0.1", conns, alive)
	}
}

func modelKernelConfig() config.KernelConfig { return config.KernelConfig{} }

func freeTsubasaUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return port
}

func startTsubasaTestEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], addr)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func TestTsubasaXrayAdapterLifecycle(t *testing.T) {
	echo := startTsubasaTestEcho(t)
	port := freeTsubasaUDPPort(t)
	nc := tsubasaTestNode()
	nc.ServerPort = port
	nc.TsubasaUpstream = echo.String()

	x := New(config.KernelConfig{})
	if !containsString(x.Protocols(), "tsubasa") {
		t.Fatal("Protocols() must include tsubasa")
	}
	users := []model.UserSpec{{ID: 1, UUID: "cred-adapter-one"}}
	if err := x.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !x.IsRunning() {
		t.Fatal("IsRunning() = false after Start")
	}
	if _, _, _, err := x.GetUserTraffic(context.Background()); err != nil {
		t.Fatalf("GetUserTraffic: %v", err)
	}

	// Adding a user restarts the tsubasa service with the new peer set.
	if added, err := x.AddUsers([]model.UserSpec{{ID: 2, UUID: "cred-adapter-two"}}); err != nil || added != 1 {
		t.Fatalf("AddUsers = %d, %v; want 1, nil", added, err)
	}
	// Removing one keeps the service running.
	if removed, err := x.RemoveUsers([]model.UserSpec{{ID: 1, UUID: "cred-adapter-one"}}); err != nil || removed != 1 {
		t.Fatalf("RemoveUsers = %d, %v; want 1, nil", removed, err)
	}
	// Limits-only UpdateUsers is absorbed without restart.
	if added, removed, err := x.UpdateUsers([]model.UserSpec{{ID: 2, UUID: "cred-adapter-two", SpeedLimit: 10}}); err != nil || added != 0 || removed != 0 {
		t.Fatalf("UpdateUsers = %d/%d, %v; want 0/0, nil", added, removed, err)
	}
	x.Stop()
	if x.IsRunning() {
		t.Fatal("IsRunning() = true after Stop")
	}
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
