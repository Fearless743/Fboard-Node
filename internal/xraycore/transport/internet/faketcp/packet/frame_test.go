package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func testTemplate() HeaderTemplate {
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	return NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("192.168.100.10"), netip.MustParseAddr("203.0.113.10"), 45000, 443)
}

func testTemplateV6() HeaderTemplate {
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	return NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::20"), 45000, 443)
}

func TestBuildAndParseControlAndDataFrames(t *testing.T) {
	tpl := testTemplate()
	pool := NewFramePool()
	buf := pool.Get()
	defer pool.Put(buf)

	var parsed ParsedFrame

	// SYN
	n := tpl.BuildSYN(buf[:], 1000, 1)
	if n != SYNFrameLen {
		t.Fatalf("BuildSYN len = %d, want %d", n, SYNFrameLen)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(SYN) failed: %v", err)
	}
	if parsed.Flags != FlagSYN || parsed.Seq != 1000 || parsed.Window != DefaultWindow || len(parsed.Payload) != 0 {
		t.Errorf("unexpected SYN parsed: %+v", parsed)
	}
	// Verify TCP DataOffset = 8 (32B) and 12B options present
	if buf[46]>>4 != 8 {
		t.Errorf("SYN DataOffset = %d, want 8", buf[46]>>4)
	}

	// SYN-ACK
	n = tpl.BuildSYNACK(buf[:], 2000, 1001, 2)
	if n != SYNFrameLen {
		t.Fatalf("BuildSYNACK len = %d, want %d", n, SYNFrameLen)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(SYNACK) failed: %v", err)
	}
	if parsed.Flags != (FlagSYN|FlagACK) || parsed.Seq != 2000 || parsed.Ack != 1001 {
		t.Errorf("unexpected SYNACK parsed: %+v", parsed)
	}

	// ACK
	n = tpl.BuildACK(buf[:], 1001, 2001, 3)
	if n != FixedHeaderLen {
		t.Fatalf("BuildACK len = %d, want %d", n, FixedHeaderLen)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(ACK) failed: %v", err)
	}
	if parsed.Flags != FlagACK || parsed.Seq != 1001 || parsed.Ack != 2001 {
		t.Errorf("unexpected ACK parsed: %+v", parsed)
	}

	// RST
	n = tpl.BuildRST(buf[:], 1001, 2001, 4)
	if n != FixedHeaderLen {
		t.Fatalf("BuildRST len = %d, want %d", n, FixedHeaderLen)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(RST) failed: %v", err)
	}
	if parsed.Flags != (FlagRST | FlagACK) {
		t.Errorf("unexpected RST flags: 0x%x", parsed.Flags)
	}

	// Data frame (zero-copy headroom)
	payload := []byte("hello zero-copy faketcp payload!")
	copy(buf[FixedHeaderLen:], payload)
	n, err := tpl.BuildDataFrame(buf[:], len(payload), 1001, 2001, 5)
	if err != nil {
		t.Fatalf("BuildDataFrame failed: %v", err)
	}
	if n != FixedHeaderLen+len(payload) {
		t.Fatalf("BuildDataFrame len = %d, want %d", n, FixedHeaderLen+len(payload))
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(Data) failed: %v", err)
	}
	if parsed.Flags != (FlagPSH|FlagACK) || !bytes.Equal(parsed.Payload, payload) {
		t.Errorf("unexpected data frame: flags=0x%x payload=%q", parsed.Flags, parsed.Payload)
	}
	// Verify parsed.Payload aliases buf directly (zero copy)
	if &parsed.Payload[0] != &buf[FixedHeaderLen] {
		t.Errorf("parsed.Payload does not alias input buffer")
	}
}

func TestParseFrameMalformedAndVLAN(t *testing.T) {
	tpl := testTemplate()
	var buf [MaxFrameSize]byte
	copy(buf[FixedHeaderLen:], []byte("vlan-test"))
	n, err := tpl.BuildDataFrame(buf[:], 9, 10, 20, 7)
	if err != nil {
		t.Fatalf("BuildDataFrame failed: %v", err)
	}

	// 1. Insert 4-byte 802.1Q VLAN tag (0x8100, VID=100)
	vlanFrame := make([]byte, n+4)
	copy(vlanFrame[0:12], buf[0:12])
	binary.BigEndian.PutUint16(vlanFrame[12:14], EtherTypeVLAN)
	binary.BigEndian.PutUint16(vlanFrame[14:16], 100)
	copy(vlanFrame[16:], buf[12:n])

	var parsed ParsedFrame
	if err := ParseFrame(vlanFrame, true, &parsed); err != nil {
		t.Fatalf("ParseFrame(VLAN) failed: %v", err)
	}
	if string(parsed.Payload) != "vlan-test" {
		t.Errorf("VLAN payload = %q, want vlan-test", parsed.Payload)
	}

	// 2. Non-IPv4 EtherType (ARP 0x0806)
	arp := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)
	if err := ParseFrame(arp, true, &parsed); err == nil {
		t.Errorf("expected error for ARP frame")
	}

	// 3. Truncated Ethernet (<14B)
	if err := ParseFrame(buf[:10], true, &parsed); err == nil {
		t.Errorf("expected error for truncated Eth")
	}

	// 4. Truncated VLAN (<18B)
	if err := ParseFrame(vlanFrame[:16], true, &parsed); err == nil {
		t.Errorf("expected error for truncated VLAN")
	}

	// 5. IPv4 IHL < 5
	badIHL := append([]byte(nil), buf[:n]...)
	badIHL[14] = 0x43
	if err := ParseFrame(badIHL, false, &parsed); err == nil {
		t.Errorf("expected error for IHL < 5")
	}

	// 6. IPv4 TotalLength > len
	badTot := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(badTot[16:18], 999)
	if err := ParseFrame(badTot, false, &parsed); err == nil {
		t.Errorf("expected error for TotalLength > len")
	}

	// 7. TCP DataOffset < 5
	badDO := append([]byte(nil), buf[:n]...)
	badDO[46] = 0x30
	if err := ParseFrame(badDO, false, &parsed); err == nil {
		t.Errorf("expected error for TCP DataOffset < 5")
	}

	// 8. TCP DataOffset*4 > tcpLen
	badDO2 := append([]byte(nil), buf[:n]...)
	badDO2[46] = 0xF0 // 60B > tcpLen
	if err := ParseFrame(badDO2, false, &parsed); err == nil {
		t.Errorf("expected error for TCP DataOffset exceeding tcpLen")
	}

	// 9. Bad IPv4 checksum
	badIPCS := append([]byte(nil), buf[:n]...)
	badIPCS[24] ^= 0xFF
	if err := ParseFrame(badIPCS, true, &parsed); err == nil {
		t.Errorf("expected error for bad IPv4 checksum")
	}

	// 10. Bad TCP checksum
	badTCPCS := append([]byte(nil), buf[:n]...)
	badTCPCS[n-1] ^= 0x01
	if err := ParseFrame(badTCPCS, true, &parsed); err == nil {
		t.Errorf("expected error for bad TCP checksum")
	}

	// 11. ParseFrameDataFast skips redundant software TCP checksum on data packets
	//     (protected by 128-bit AEAD), while still enforcing IPv4 checksum and control-frame TCP checksum.
	if err := ParseFrameDataFast(badTCPCS, true, &parsed); err != nil {
		t.Errorf("ParseFrameDataFast should defer payload checksum to AEAD: %v", err)
	}
	if err := ParseFrameDataFast(badIPCS, true, &parsed); err == nil {
		t.Errorf("ParseFrameDataFast must still reject bad IPv4 header checksum")
	}
	var synBuf [MaxFrameSize]byte
	synLen := tpl.BuildSYN(synBuf[:], 1000, 1)
	synBuf[synLen-1] ^= 0x01
	if err := ParseFrameDataFast(synBuf[:synLen], true, &parsed); err == nil {
		t.Errorf("ParseFrameDataFast must still verify TCP checksum on SYN control frames")
	}
}

func TestSealDataFrameRejectsOversizedPayload(t *testing.T) {
	tpl := testTemplate()
	var buf [MaxFrameSize]byte
	if _, err := tpl.BuildDataFrame(buf[:], MaxTCPPayload+1, 1, 1, 1); err == nil {
		t.Fatalf("expected error for oversized payload (%d bytes)", MaxTCPPayload+1)
	}
}

func TestBuildAndParseZeroAllocs(t *testing.T) {
	tpl := testTemplate()
	var buf [MaxFrameSize]byte
	var parsed ParsedFrame

	allocsBuild := testing.AllocsPerRun(1000, func() {
		_, err := tpl.BuildDataFrame(buf[:], 1350, 100, 200, 1)
		if err != nil {
			t.Fatal(err)
		}
	})
	if allocsBuild != 0 {
		t.Errorf("BuildDataFrame allocs = %v, want 0", allocsBuild)
	}

	n, _ := tpl.BuildDataFrame(buf[:], 1350, 100, 200, 1)
	allocsParse := testing.AllocsPerRun(1000, func() {
		if err := ParseFrame(buf[:n], true, &parsed); err != nil {
			t.Fatal(err)
		}
	})
	if allocsParse != 0 {
		t.Errorf("ParseFrame allocs = %v, want 0", allocsParse)
	}
}

func TestIPv6BuildParseVLANExtHdrAndZeroAllocs(t *testing.T) {
	tpl := testTemplateV6()
	if !tpl.IsIPv6() || tpl.HeaderLen() != FixedHeaderLenV6 || tpl.MaxTCPPayload() != MaxTCPPayloadV6 {
		t.Fatalf("unexpected v6 template properties: isV6=%v hdrLen=%d maxPay=%d", tpl.IsIPv6(), tpl.HeaderLen(), tpl.MaxTCPPayload())
	}

	var buf [MaxFrameSize]byte
	var parsed ParsedFrame

	// SYN (86 bytes, MSS=1440)
	n := tpl.BuildSYN(buf[:], 1000, 1)
	if n != SYNFrameLenV6 {
		t.Fatalf("BuildSYN(v6) len = %d, want %d", n, SYNFrameLenV6)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(v6 SYN) failed: %v", err)
	}
	if parsed.SrcIP != netip.MustParseAddr("2001:db8:1::10") || parsed.DstIP != netip.MustParseAddr("2001:db8:2::20") {
		t.Errorf("v6 SYN IPs mismatch: %v -> %v", parsed.SrcIP, parsed.DstIP)
	}
	if parsed.Flags != FlagSYN || parsed.Seq != 1000 || parsed.SrcPort != 45000 || parsed.DstPort != 443 {
		t.Errorf("unexpected v6 SYN parsed: %+v", parsed)
	}

	// SYN-ACK
	n = tpl.BuildSYNACK(buf[:], 2000, 1001, 2)
	if n != SYNFrameLenV6 {
		t.Fatalf("BuildSYNACK(v6) len = %d, want %d", n, SYNFrameLenV6)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(v6 SYNACK) failed: %v", err)
	}

	// ACK & RST
	n = tpl.BuildACK(buf[:], 1001, 2001, 3)
	if n != FixedHeaderLenV6 {
		t.Fatalf("BuildACK(v6) len = %d, want %d", n, FixedHeaderLenV6)
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(v6 ACK) failed: %v", err)
	}

	// Data frame (zero-copy headroom at FixedHeaderLenV6)
	payload := []byte("hello ipv6 zero-copy faketcp!")
	copy(buf[tpl.HeaderLen():], payload)
	n, err := tpl.BuildDataFrame(buf[:], len(payload), 1001, 2001, 5)
	if err != nil {
		t.Fatalf("BuildDataFrame(v6) failed: %v", err)
	}
	if n != FixedHeaderLenV6+len(payload) {
		t.Fatalf("BuildDataFrame(v6) len = %d, want %d", n, FixedHeaderLenV6+len(payload))
	}
	if err := ParseFrame(buf[:n], true, &parsed); err != nil {
		t.Fatalf("ParseFrame(v6 Data) failed: %v", err)
	}
	if !bytes.Equal(parsed.Payload, payload) || &parsed.Payload[0] != &buf[FixedHeaderLenV6] {
		t.Errorf("v6 data payload mismatch or not zero-copy")
	}

	// Bad TCP checksum must fail ParseFrame, and SYN bad checksum must fail ParseFrameDataFast
	bad := append([]byte(nil), buf[:n]...)
	bad[n-1] ^= 0x01
	if err := ParseFrame(bad, true, &parsed); err == nil {
		t.Errorf("expected bad IPv6 TCP checksum error")
	}
	if err := ParseFrameDataFast(bad, true, &parsed); err != nil {
		t.Errorf("ParseFrameDataFast should defer data checksum to AEAD: %v", err)
	}
	var synBuf [MaxFrameSize]byte
	synLen := tpl.BuildSYN(synBuf[:], 1000, 1)
	synBuf[synLen-1] ^= 0x01
	if err := ParseFrameDataFast(synBuf[:synLen], true, &parsed); err == nil {
		t.Errorf("ParseFrameDataFast must still verify IPv6 TCP checksum on SYN")
	}

	// 802.1Q VLAN + IPv6
	vlanFrame := make([]byte, n+4)
	copy(vlanFrame[0:12], buf[0:12])
	binary.BigEndian.PutUint16(vlanFrame[12:14], EtherTypeVLAN)
	binary.BigEndian.PutUint16(vlanFrame[14:16], 200)
	copy(vlanFrame[16:], buf[12:n])
	if err := ParseFrame(vlanFrame, true, &parsed); err != nil || !bytes.Equal(parsed.Payload, payload) {
		t.Fatalf("ParseFrame(VLAN+IPv6) failed: %v", err)
	}

	// Oversized IPv6 TCP payload (>1440) rejected
	if _, err := tpl.BuildDataFrame(buf[:], MaxTCPPayloadV6+1, 1, 1, 1); err == nil {
		t.Errorf("expected error for oversized IPv6 payload (%d bytes)", MaxTCPPayloadV6+1)
	}

	// Zero-allocation verification for IPv6 build & parse
	allocsBuild := testing.AllocsPerRun(1000, func() {
		_, err := tpl.BuildDataFrame(buf[:], 1350, 100, 200, 1)
		if err != nil {
			t.Fatal(err)
		}
	})
	if allocsBuild != 0 {
		t.Errorf("IPv6 BuildDataFrame allocs = %v, want 0", allocsBuild)
	}
	n, _ = tpl.BuildDataFrame(buf[:], 1350, 100, 200, 1)
	allocsParseV6 := testing.AllocsPerRun(1000, func() {
		if err := ParseFrame(buf[:n], true, &parsed); err != nil {
			t.Fatal(err)
		}
	})
	if allocsParseV6 != 0 {
		t.Errorf("IPv6 ParseFrame allocs = %v, want 0", allocsParseV6)
	}
}

func BenchmarkBuildDataFrame(b *testing.B) {
	tpl := testTemplate()
	var buf [MaxFrameSize]byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = tpl.BuildDataFrame(buf[:], 1350, uint32(i), 100, uint16(i))
	}
}

func BenchmarkParseFrame(b *testing.B) {
	tpl := testTemplate()
	var buf [MaxFrameSize]byte
	n, _ := tpl.BuildDataFrame(buf[:], 1350, 1, 100, 1)
	var parsed ParsedFrame
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ParseFrame(buf[:n], true, &parsed)
	}
}

func refSumBytes(b []byte) uint32 {
	var sum uint32
	n := len(b)
	i := 0
	for ; i+1 < n; i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < n {
		sum += uint32(b[i]) << 8
	}
	return sum
}

func TestChecksumEquivalenceAllLengths(t *testing.T) {
	pseudo := PseudoHeaderSum([4]byte{192, 168, 1, 4}, [4]byte{45, 129, 9, 105}, ProtoTCP)
	buf := make([]byte, 1520)
	for length := 0; length <= len(buf); length++ {
		seg := buf[:length]
		for j := range seg {
			seg[j] = byte((j*131 + length*17) & 0xFF)
		}
		got := TCPChecksum(pseudo, seg)
		want := foldChecksum(pseudo + uint32(len(seg)) + refSumBytes(seg))
		if got != want {
			t.Fatalf("length=%d: got=%#04x want=%#04x", length, got, want)
		}
		// All-0xFF stress test for carry saturation
		for j := range seg {
			seg[j] = 0xFF
		}
		gotFF := TCPChecksum(pseudo, seg)
		wantFF := foldChecksum(pseudo + uint32(len(seg)) + refSumBytes(seg))
		if gotFF != wantFF {
			t.Fatalf("all-FF length=%d: got=%#04x want=%#04x", length, gotFF, wantFF)
		}
	}
}

func BenchmarkTCPChecksumRef(b *testing.B) {
	pseudo := PseudoHeaderSum([4]byte{192, 168, 1, 4}, [4]byte{45, 129, 9, 105}, ProtoTCP)
	seg := make([]byte, 1460)
	for i := range seg {
		seg[i] = byte(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = foldChecksum(pseudo + uint32(len(seg)) + refSumBytes(seg))
	}
}

func BenchmarkTCPChecksum64(b *testing.B) {
	pseudo := PseudoHeaderSum([4]byte{192, 168, 1, 4}, [4]byte{45, 129, 9, 105}, ProtoTCP)
	seg := make([]byte, 1460)
	for i := range seg {
		seg[i] = byte(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = TCPChecksum(pseudo, seg)
	}
}
