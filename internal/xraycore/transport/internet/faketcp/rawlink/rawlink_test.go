package rawlink

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"
)

func TestBuildBPFFilters(t *testing.T) {
	srv := BuildServerBPF(netip.MustParseAddr("10.0.0.1"), 443)
	wantSrv := "tcp and dst host 10.0.0.1 and dst port 443"
	if srv != wantSrv {
		t.Errorf("BuildServerBPF = %q, want %q", srv, wantSrv)
	}

	cli := BuildClientBPF(netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("203.0.113.10"), 443)
	wantCli := "tcp and src host 203.0.113.10 and src port 443 and dst host 192.168.1.5"
	if cli != wantCli {
		t.Errorf("BuildClientBPF = %q, want %q", cli, wantCli)
	}

	multi := FilterSpec{
		IsServer: false,
		LocalIP:  netip.MustParseAddr("192.168.1.5"),
		Peers: []RemotePeer{
			{RemoteIP: netip.MustParseAddr("203.0.113.10"), Port: 443},
			{RemoteIP: netip.MustParseAddr("203.0.113.11"), Port: 40443},
			{RemoteIP: netip.MustParseAddr("203.0.113.10"), Port: 443}, // duplicate ignored
		},
	}
	wantMulti := "tcp and dst host 192.168.1.5 and ((src host 203.0.113.10 and src port 443) or (src host 203.0.113.11 and src port 40443))"
	if got := multi.BPFString(); got != wantMulti {
		t.Errorf("multi.BPFString() = %q, want %q", got, wantMulti)
	}

	// IPv6 BPF strings
	if got := BuildServerBPF(netip.IPv6Unspecified(), 443); got != "ip6 and tcp and dst port 443" {
		t.Errorf("BuildServerBPF(::) = %q", got)
	}
	if got := BuildServerBPF(netip.MustParseAddr("2001:db8::1"), 443); got != "ip6 and tcp and dst host 2001:db8::1 and dst port 443" {
		t.Errorf("BuildServerBPF(v6) = %q", got)
	}
	if got := BuildClientBPF(netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1"), 40443); got != "ip6 and tcp and src host 2001:db8::1 and src port 40443 and dst host 2001:db8::2" {
		t.Errorf("BuildClientBPF(v6) = %q", got)
	}
	multiV6 := FilterSpec{
		IsServer: false,
		LocalIP:  netip.MustParseAddr("2001:db8::2"),
		Peers: []RemotePeer{
			{RemoteIP: netip.MustParseAddr("2001:db8::10"), Port: 443},
			{RemoteIP: netip.MustParseAddr("2001:db8::20"), Port: 40443},
		},
	}
	wantMultiV6 := "ip6 and tcp and dst host 2001:db8::2 and ((src host 2001:db8::10 and src port 443) or (src host 2001:db8::20 and src port 40443))"
	if got := multiV6.BPFString(); got != wantMultiV6 {
		t.Errorf("multiV6.BPFString() = %q, want %q", got, wantMultiV6)
	}
}

func evalBPF(prog []bpfInsn, pkt []byte) bool {
	var a, x uint32
	pc := 0
	for pc < len(prog) {
		ins := prog[pc]
		switch ins.Code {
		case bpfLD | bpfW | bpfABS:
			a = uint32(pkt[ins.K])<<24 | uint32(pkt[ins.K+1])<<16 | uint32(pkt[ins.K+2])<<8 | uint32(pkt[ins.K+3])
		case bpfLD | bpfH | bpfABS:
			a = uint32(pkt[ins.K])<<8 | uint32(pkt[ins.K+1])
		case bpfLD | bpfB | bpfABS:
			a = uint32(pkt[ins.K])
		case bpfLD | bpfH | bpfIND:
			off := x + ins.K
			a = uint32(pkt[off])<<8 | uint32(pkt[off+1])
		case bpfLDX | bpfB | bpfMSH:
			x = uint32(pkt[ins.K]&0x0f) * 4
		case bpfJMP | bpfJEQ | bpfK:
			if a == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if (a & ins.K) != 0 {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case bpfRET | bpfK:
			return ins.K > 0
		default:
			return false
		}
		pc++
	}
	return false
}

func makeFakeEthTCP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16) []byte {
	if srcIP.Is6() || dstIP.Is6() {
		pkt := make([]byte, 74)
		pkt[12], pkt[13] = 0x86, 0xDD // IPv6
		pkt[14] = 0x60
		pkt[20] = 6 // NextHeader = TCP
		s16 := srcIP.As16()
		d16 := dstIP.As16()
		copy(pkt[22:38], s16[:])
		copy(pkt[38:54], d16[:])
		pkt[54], pkt[55] = byte(srcPort>>8), byte(srcPort)
		pkt[56], pkt[57] = byte(dstPort>>8), byte(dstPort)
		return pkt
	}
	pkt := make([]byte, 54)
	pkt[12], pkt[13] = 0x08, 0x00 // IPv4
	pkt[14] = 0x45                // IHL=5 (20B)
	pkt[23] = 6                   // TCP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[26:30], s4[:])
	copy(pkt[30:34], d4[:])
	pkt[34], pkt[35] = byte(srcPort>>8), byte(srcPort)
	pkt[36], pkt[37] = byte(dstPort>>8), byte(dstPort)
	return pkt
}

func TestBuildFlowBPFMultiPeer(t *testing.T) {
	localIP := netip.MustParseAddr("192.168.1.4")
	peers := []RemotePeer{
		{RemoteIP: netip.MustParseAddr("203.0.113.10"), Port: 40443},
		{RemoteIP: netip.MustParseAddr("203.0.113.11"), Port: 40443},
		{RemoteIP: netip.MustParseAddr("198.51.100.10"), Port: 40443},
		{RemoteIP: netip.MustParseAddr("198.51.100.11"), Port: 40443},
	}
	prog := buildFlowBPF(FilterSpec{IsServer: false, LocalIP: localIP, Peers: peers})

	for _, p := range peers {
		if !evalBPF(prog, makeFakeEthTCP(p.RemoteIP, localIP, p.Port, 51234)) {
			t.Fatalf("expected match for peer %v:%d", p.RemoteIP, p.Port)
		}
	}
	if evalBPF(prog, makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), localIP, 40443, 51234)) {
		t.Fatalf("unexpected match for unknown src IP")
	}
	if evalBPF(prog, makeFakeEthTCP(peers[1].RemoteIP, localIP, 443, 51234)) {
		t.Fatalf("unexpected match for wrong src port")
	}
	if evalBPF(prog, makeFakeEthTCP(peers[0].RemoteIP, netip.MustParseAddr("192.168.1.99"), 40443, 51234)) {
		t.Fatalf("unexpected match for wrong dst IP")
	}
}

func TestBuildFlowBPFV6ClientAndServer(t *testing.T) {
	localV6 := netip.MustParseAddr("2001:db8:1::100")
	peers := []RemotePeer{
		{RemoteIP: netip.MustParseAddr("2001:db8:a::1"), Port: 40443},
		{RemoteIP: netip.MustParseAddr("2001:db8:b::2"), Port: 443},
		{RemoteIP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 8443},
	}
	cliProg := buildFlowBPF(FilterSpec{IsServer: false, LocalIP: localV6, Peers: peers})
	for _, p := range peers {
		if !evalBPF(cliProg, makeFakeEthTCP(p.RemoteIP, localV6, p.Port, 51234)) {
			t.Fatalf("v6 client BPF rejected matching peer %v:%d", p.RemoteIP, p.Port)
		}
	}
	if evalBPF(cliProg, makeFakeEthTCP(netip.MustParseAddr("2001:db8:c::9"), localV6, 40443, 51234)) {
		t.Fatalf("v6 client BPF accepted unknown src IP")
	}
	if evalBPF(cliProg, makeFakeEthTCP(peers[0].RemoteIP, localV6, 443, 51234)) {
		t.Fatalf("v6 client BPF accepted wrong src port")
	}
	if evalBPF(cliProg, makeFakeEthTCP(peers[0].RemoteIP, netip.MustParseAddr("2001:db8:1::999"), 40443, 51234)) {
		t.Fatalf("v6 client BPF accepted wrong dst IP")
	}
	if evalBPF(cliProg, makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("192.168.1.4"), 40443, 51234)) {
		t.Fatalf("v6 client BPF accepted IPv4 frame")
	}

	// Server specific IPv6
	srvProg := buildFlowBPF(FilterSpec{IsServer: true, LocalIP: localV6, Port: 443})
	if !evalBPF(srvProg, makeFakeEthTCP(peers[0].RemoteIP, localV6, 51234, 443)) {
		t.Fatalf("v6 server BPF rejected matching packet")
	}
	if evalBPF(srvProg, makeFakeEthTCP(peers[0].RemoteIP, localV6, 51234, 22)) {
		t.Fatalf("v6 server BPF accepted wrong dport")
	}
	if evalBPF(srvProg, makeFakeEthTCP(peers[0].RemoteIP, netip.MustParseAddr("2001:db8:1::200"), 51234, 443)) {
		t.Fatalf("v6 server BPF accepted wrong dst IP")
	}

	// Server unspecified [::] (IPv6-only when DualStack=false)
	srvAnyProg := buildFlowBPF(FilterSpec{IsServer: true, LocalIP: netip.IPv6Unspecified(), Port: 443})
	if !evalBPF(srvAnyProg, makeFakeEthTCP(peers[0].RemoteIP, netip.MustParseAddr("2001:db8:1::200"), 51234, 443)) {
		t.Fatalf("v6 server [::] BPF rejected valid IPv6 packet")
	}
	if evalBPF(srvAnyProg, makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("10.0.0.1"), 51234, 443)) {
		t.Fatalf("v6 server [::] BPF accepted IPv4 packet")
	}

	// Dual-stack server (IPv4 + IPv6 on same port)
	dualSpec := FilterSpec{IsServer: true, DualStack: true, LocalIP: netip.IPv6Unspecified(), Port: 40443}
	if got, want := dualSpec.BPFString(), "(tcp and dst port 40443) or (ip6 and tcp and dst port 40443)"; got != want {
		t.Fatalf("dualSpec.BPFString() = %q, want %q", got, want)
	}
	dualProg := buildFlowBPF(dualSpec)
	if !evalBPF(dualProg, makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("10.0.0.1"), 51234, 40443)) {
		t.Fatalf("dual-stack BPF rejected valid IPv4 packet")
	}
	if !evalBPF(dualProg, makeFakeEthTCP(peers[0].RemoteIP, localV6, 51234, 40443)) {
		t.Fatalf("dual-stack BPF rejected valid IPv6 packet")
	}
	if evalBPF(dualProg, makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("10.0.0.1"), 51234, 443)) {
		t.Fatalf("dual-stack BPF accepted wrong IPv4 dport")
	}
	if evalBPF(dualProg, makeFakeEthTCP(peers[0].RemoteIP, localV6, 51234, 443)) {
		t.Fatalf("dual-stack BPF accepted wrong IPv6 dport")
	}
	arp := makeFakeEthTCP(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("10.0.0.1"), 51234, 40443)
	arp[12], arp[13] = 0x08, 0x06
	if evalBPF(dualProg, arp) {
		t.Fatalf("dual-stack BPF accepted ARP frame")
	}
}

func TestMockPairTransferDropReorderAndClose(t *testing.T) {
	a, b := NewMockPair()
	defer a.Close()
	defer b.Close()

	// Normal transfer
	if err := a.WritePacketData([]byte("pkt1")); err != nil {
		t.Fatalf("WritePacketData: %v", err)
	}
	got, err := b.ZeroCopyReadPacketData()
	if err != nil || string(got) != "pkt1" {
		t.Fatalf("got (%q, %v), want (pkt1, nil)", got, err)
	}

	// Drop function
	a.SetDropFunc(func(raw []byte) bool {
		return bytes.Equal(raw, []byte("dropme"))
	})
	_ = a.WritePacketData([]byte("dropme"))
	_ = a.WritePacketData([]byte("keepme"))
	got, err = b.ZeroCopyReadPacketData()
	if err != nil || string(got) != "keepme" {
		t.Fatalf("after drop got (%q, %v), want (keepme, nil)", got, err)
	}

	// Reorder 2 packets
	a.SetDropFunc(nil)
	a.SetReorder(2)
	_ = a.WritePacketData([]byte("first"))
	_ = a.WritePacketData([]byte("second"))
	g1, _ := b.ZeroCopyReadPacketData()
	g2, _ := b.ZeroCopyReadPacketData()
	if string(g1) != "second" || string(g2) != "first" {
		t.Errorf("reorder got (%q, %q), want (second, first)", g1, g2)
	}

	// Close unblocks reader
	done := make(chan error, 1)
	go func() {
		_, err := b.ZeroCopyReadPacketData()
		done <- err
	}()
	_ = b.Close()
	if err := <-done; err != io.EOF {
		t.Errorf("Close reader err = %v, want io.EOF", err)
	}
}

func TestDiscoverNetEnvManualOverride(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("no network interfaces found")
	}
	var chosen string
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) != 0 {
			chosen = iface.Name
			break
		}
	}
	if chosen == "" {
		t.Skip("no active network interface")
	}

	env, err := DiscoverNetEnv(netip.MustParseAddr("203.0.113.10"), chosen, "192.0.2.10", "aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatalf("DiscoverNetEnv with IPv4 overrides failed: %v", err)
	}
	if env.InterfaceName != chosen {
		t.Errorf("InterfaceName = %q, want %q", env.InterfaceName, chosen)
	}
	if env.LocalIP != netip.MustParseAddr("192.0.2.10") {
		t.Errorf("LocalIP = %v", env.LocalIP)
	}
	if env.GatewayMAC != ([6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Errorf("GatewayMAC = %v", env.GatewayMAC)
	}

	env6, err := DiscoverNetEnv(netip.MustParseAddr("2001:db8::10"), chosen, "2001:db8::2", "11:22:33:44:55:66")
	if err != nil {
		t.Fatalf("DiscoverNetEnv with IPv6 overrides failed: %v", err)
	}
	if env6.InterfaceName != chosen || env6.LocalIP != netip.MustParseAddr("2001:db8::2") || env6.GatewayMAC != ([6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}) {
		t.Errorf("unexpected IPv6 env: %+v", env6)
	}
}
