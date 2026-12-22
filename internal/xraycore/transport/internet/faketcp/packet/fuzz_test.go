package packet

import (
	"net"
	"net/netip"
	"testing"
)

func FuzzParseFrameDataFast(f *testing.F) {
	// Seed valid IPv4, IPv6, SYN-with-options, and VLAN frames.
	srcMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dstMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	tpl4 := NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("203.0.113.10"), 45000, 443)
	tpl6 := NewHeaderTemplate(srcMAC, dstMAC, netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:2::20"), 45000, 443)

	var buf [MaxFrameSize]byte
	n := tpl4.BuildSYN(buf[:], 1000, 1)
	f.Add(append([]byte(nil), buf[:n]...))

	copy(buf[FixedHeaderLenV4:], []byte("fuzz-ipv4-payload"))
	if n, err := tpl4.BuildDataFrame(buf[:], 17, 1001, 2001, 2); err == nil {
		f.Add(append([]byte(nil), buf[:n]...))
	}

	n = tpl6.BuildSYN(buf[:], 3000, 0)
	f.Add(append([]byte(nil), buf[:n]...))

	copy(buf[FixedHeaderLenV6:], []byte("fuzz-ipv6-payload"))
	if n, err := tpl6.BuildDataFrame(buf[:], 17, 3001, 4001, 0); err == nil {
		f.Add(append([]byte(nil), buf[:n]...))
	}

	// Edge-case truncated seeds
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x86, 0xDD})

	f.Fuzz(func(t *testing.T, data []byte) {
		var pf ParsedFrame
		if err := ParseFrameDataFast(data, true, &pf); err == nil {
			_ = ParseTCPOptions(pf.Options)
		}
		_ = ParseFrame(data, true, &pf)
		_ = ParseFrame(data, false, &pf)
	})
}

func FuzzParseTCPOptions(f *testing.F) {
	f.Add(synTCPOptionsV4[:])
	f.Add(synTCPOptionsV6[:])
	f.Add([]byte{0x02, 0x04, 0x05, 0xB4, 0x01, 0x01, 0x04, 0x02, 0x01, 0x03, 0x03, 0x07})
	f.Add([]byte{0x08, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0x02, 0x00}) // malformed zero length
	f.Add([]byte{0x03, 0x03, 0xff})

	f.Fuzz(func(t *testing.T, opts []byte) {
		offer := ParseTCPOptions(opts)
		if offer.Scale > 14 || offer.Scale < -1 {
			t.Fatalf("out-of-range WScale %d", offer.Scale)
		}
	})
}
