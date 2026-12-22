package packet

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// sumBytes accumulates 16-bit big-endian words into a 32-bit one's-complement sum
// using 64-bit word loads and hardware carry-chain addition.
func sumBytes(b []byte) uint32 {
	var sum, carry uint64
	n := len(b)
	i := 0
	for ; i+31 < n; i += 32 {
		w0 := binary.BigEndian.Uint64(b[i : i+8])
		w1 := binary.BigEndian.Uint64(b[i+8 : i+16])
		w2 := binary.BigEndian.Uint64(b[i+16 : i+24])
		w3 := binary.BigEndian.Uint64(b[i+24 : i+32])
		sum, carry = bits.Add64(sum, w0, carry)
		sum, carry = bits.Add64(sum, w1, carry)
		sum, carry = bits.Add64(sum, w2, carry)
		sum, carry = bits.Add64(sum, w3, carry)
	}
	for ; i+7 < n; i += 8 {
		w := binary.BigEndian.Uint64(b[i : i+8])
		sum, carry = bits.Add64(sum, w, carry)
	}
	sum, carry = bits.Add64(sum, carry, 0)
	sum64 := uint64(uint32(sum)) + (sum >> 32) + carry
	for ; i+3 < n; i += 4 {
		sum64 += uint64(binary.BigEndian.Uint32(b[i : i+4]))
	}
	if i+1 < n {
		sum64 += uint64(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
	}
	if i < n {
		sum64 += uint64(b[i]) << 8
	}
	for (sum64 >> 32) != 0 {
		sum64 = (sum64 & 0xFFFFFFFF) + (sum64 >> 32)
	}
	// Fold 32-bit -> <= 0x1FFFE so callers adding pseudoSum+len in uint32 cannot overflow.
	sum64 = (sum64 & 0xFFFF) + (sum64 >> 16)
	return uint32(sum64)
}

func foldChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// IPv4Checksum computes the RFC 1071 header checksum for an IPv4 header.
// Callers must zero bytes [10:12] before computing for TX, or expect 0 for valid RX.
func IPv4Checksum(hdr []byte) uint16 {
	return foldChecksum(sumBytes(hdr))
}

// PseudoHeaderSum precomputes the constant portion of the IPv4 TCP pseudo-header sum
// (srcIP + dstIP + protocol), excluding the variable TCP segment length.
func PseudoHeaderSum(srcIP, dstIP [4]byte, proto uint8) uint32 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(proto)
	return sum
}

// PseudoHeaderSumV6 precomputes the constant portion of the IPv6 TCP pseudo-header sum
// (srcIP + dstIP + nextHeader), excluding the variable TCP segment length.
func PseudoHeaderSumV6(srcIP, dstIP [16]byte, proto uint8) uint32 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(srcIP[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dstIP[i : i+2]))
	}
	sum += uint32(proto)
	return sum
}

// PseudoHeaderSumAddr precomputes the IPv4 or IPv6 TCP pseudo-header sum for netip.Addr endpoints.
func PseudoHeaderSumAddr(srcIP, dstIP netip.Addr, proto uint8) uint32 {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is6() || dstIP.Is6() {
		return PseudoHeaderSumV6(srcIP.As16(), dstIP.As16(), proto)
	}
	return PseudoHeaderSum(srcIP.As4(), dstIP.As4(), proto)
}

// TCPChecksum computes the TCP checksum using a precomputed pseudo-header sum and the TCP segment.
// For TX, bytes [16:18] of tcpSegment must be zeroed prior to calling.
// For RX verification, TCPChecksum returns 0 when the checksum is valid.
func TCPChecksum(pseudoSum uint32, tcpSegment []byte) uint16 {
	sum := pseudoSum + uint32(len(tcpSegment)) + sumBytes(tcpSegment)
	return foldChecksum(sum)
}
