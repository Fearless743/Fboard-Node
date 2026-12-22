package rawlink

import "encoding/binary"

// bpfInsn is a classic BPF instruction with the canonical in-kernel layout
// (struct sock_filter on Linux, struct bpf_insn on BSD/macOS).
type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Classic BPF opcodes (identical numeric values on Linux and BSD/macOS).
const (
	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfW    = 0x00
	bpfH    = 0x08
	bpfB    = 0x10
	bpfABS  = 0x20
	bpfIND  = 0x40
	bpfMSH  = 0xa0
	bpfJEQ  = 0x10
	bpfJSET = 0x40
	bpfK    = 0x00

	bpfSnapLen = 8192
)

// buildFlowBPF compiles a minimal cBPF program (operating on full Ethernet
// frames, DLT_EN10MB) that accepts only the Fake-TCP flow described by spec:
// IPv4, IPv6, or dual-stack IPv4+IPv6 + TCP, non-fragmented, matching IPs and the server port.
func buildFlowBPF(spec FilterSpec) []bpfInsn {
	if spec.IsServer && spec.DualStack {
		return buildFlowBPFDualStackServer(spec.Port)
	}
	if spec.IsIPv6() {
		return buildFlowBPFV6(spec)
	}
	return buildFlowBPFV4(spec)
}

func buildFlowBPFDualStackServer(port uint16) []bpfInsn {
	p := uint32(port)
	return []bpfInsn{
		{Code: bpfLD | bpfH | bpfABS, K: 12},                     // (0) EtherType
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 7, K: 0x0800},  // (1) IPv4? else -> (9)
		{Code: bpfLD | bpfB | bpfABS, K: 23},                     // (2) IPv4 proto
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 11, K: 6},      // (3) TCP? else -> drop (15)
		{Code: bpfLD | bpfH | bpfABS, K: 20},                     // (4) IPv4 frag flags/offset
		{Code: bpfJMP | bpfJSET | bpfK, Jt: 9, Jf: 0, K: 0x1fff}, // (5) fragmented? -> drop (15)
		{Code: bpfLDX | bpfB | bpfMSH, K: 14},                    // (6) X = IPv4 IHL
		{Code: bpfLD | bpfH | bpfIND, K: 16},                     // (7) TCP dst port
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 5, Jf: 6, K: p},       // (8) == port -> accept (14) else drop (15)
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 5, K: 0x86DD},  // (9) IPv6? else -> drop (15)
		{Code: bpfLD | bpfB | bpfABS, K: 20},                     // (10) IPv6 next header
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 3, K: 6},       // (11) TCP? else -> drop (15)
		{Code: bpfLD | bpfH | bpfABS, K: 56},                     // (12) IPv6 TCP dst port
		{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 1, K: p},       // (13) == port -> accept (14) else drop (15)
		{Code: bpfRET | bpfK, K: bpfSnapLen},                     // (14) accept
		{Code: bpfRET | bpfK, K: 0},                              // (15) drop
	}
}

func buildFlowBPFV4(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x0800 (IPv4)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x0800},
	)
	// IPv4 Protocol == 6 (TCP) at offset 14+9=23
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 23},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
	)

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			ip4 := spec.LocalIP.Unmap().As4()
			dstIP := binary.BigEndian.Uint32(ip4[:])
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
		// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		)
		// X = 4 * (byte[14] & 0x0f) = IPv4 header length
		f = append(f, bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14})
		// TCP dst port [X+16]
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 16},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
		)
	} else {
		ip4 := spec.LocalIP.Unmap().As4()
		dstIP := binary.BigEndian.Uint32(ip4[:])
		f = append(f,
			bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
			// X = 4 * (byte[14] & 0x0f) = IPv4 header length
			bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14},
		)

		peers := spec.clientPeers()
		// Keep cBPF jump offsets strictly within uint8 bounds (<254 insns); >50 peers fall back to localIP+TCP match.
		if len(peers) == 0 || len(peers) > 50 {
			f[len(f)-1] = bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen}
			dropIdx := len(f)
			f = append(f, bpfInsn{Code: bpfRET | bpfK, K: 0})
			for i := 0; i < dropIdx-1; i++ {
				if f[i].Jt == jmpDrop {
					f[i].Jt = uint8(dropIdx - (i + 1))
				}
				if f[i].Jf == jmpDrop {
					f[i].Jf = uint8(dropIdx - (i + 1))
				}
			}
			return f
		}

		for idx, p := range peers {
			r4 := p.RemoteIP.Unmap().As4()
			srcIP := binary.BigEndian.Uint32(r4[:])
			isLast := idx == len(peers)-1
			jfSrc := uint8(2)
			jfPort := uint8(0)
			if isLast {
				jfSrc = jmpDrop
				jfPort = jmpDrop
			}
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 26},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfSrc, K: srcIP},
				bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 14},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jfPort, K: uint32(p.Port)},
			)
		}
	}

	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func buildFlowBPFV6(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x86DD (IPv6)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x86DD},
	)
	// IPv6 Next Header == 6 (TCP) at offset 14+6=20
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
	)

	appendIPv6Match := func(baseOff uint32, ip16 [16]byte, jfWord [4]uint8) {
		for w := 0; w < 4; w++ {
			val := binary.BigEndian.Uint32(ip16[w*4 : w*4+4])
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: baseOff + uint32(w*4)},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfWord[w], K: val},
			)
		}
	}

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			// IPv6 DstAddr at offset 14+24=38
			appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
		}
		// TCP DstPort at offset 14+40+2=56
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 56},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
		)
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}

	// Client mode: match IPv6 DstAddr == LocalIP at offset 38
	if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
		appendIPv6Match(38, spec.LocalIP.Unmap().As16(), [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop})
	}

	peers := spec.clientPeers()
	// Each IPv6 peer check emits 10 instructions (8 for SrcAddr + 2 for SrcPort);
	// keep total program < 254 insns so uint8 cBPF jump offsets never overflow.
	if len(peers) == 0 || len(peers) > 20 {
		return finalizeFlowBPF(f, jmpAccept, jmpDrop)
	}

	for idx, p := range peers {
		isLast := idx == len(peers)-1
		jfWords := [4]uint8{8, 6, 4, 2}
		jfPort := uint8(0)
		if isLast {
			jfWords = [4]uint8{jmpDrop, jmpDrop, jmpDrop, jmpDrop}
			jfPort = jmpDrop
		}
		// IPv6 SrcAddr at offset 14+8=22
		appendIPv6Match(22, p.RemoteIP.Unmap().As16(), jfWords)
		// TCP SrcPort at offset 14+40+0=54
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 54},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jfPort, K: uint32(p.Port)},
		)
	}

	return finalizeFlowBPF(f, jmpAccept, jmpDrop)
}

func finalizeFlowBPF(f []bpfInsn, jmpAccept, jmpDrop uint8) []bpfInsn {
	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen},
		bpfInsn{Code: bpfRET | bpfK, K: 0},
	)

	// Resolve placeholder jump offsets relative to next instruction (i+1).
	for i := 0; i < acceptIdx; i++ {
		switch f[i].Jt {
		case jmpAccept:
			f[i].Jt = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		switch f[i].Jf {
		case jmpAccept:
			f[i].Jf = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

// BSD/macOS bpf(4) read buffer layout. On macOS userland, struct bpf_hdr is
// { struct timeval32 bh_tstamp (8B); u32 bh_caplen; u32 bh_datalen; u16 bh_hdrlen; }
// and records are padded to BPF_WORDALIGN (sizeof(int32) = 4).
const (
	darwinBPFCaplenOff = 8
	darwinBPFHdrlenOff = 16
	darwinBPFHdrMin    = 18
	darwinBPFAlign     = 4
)

func bpfWordAlign(x, align int) int {
	return (x + align - 1) &^ (align - 1)
}

// nextDarwinBPFRecord extracts the next captured frame from a bpf(4) read buffer
// buf[off:end]. It returns the frame payload slice (aliasing buf), the offset of
// the following record, and ok=false when no further valid record exists.
func nextDarwinBPFRecord(buf []byte, off, end int) (frame []byte, next int, ok bool) {
	if end > len(buf) {
		end = len(buf)
	}
	if off < 0 || end-off < darwinBPFHdrMin {
		return nil, end, false
	}
	hdr := buf[off:end]
	caplen := int(binary.NativeEndian.Uint32(hdr[darwinBPFCaplenOff : darwinBPFCaplenOff+4]))
	hdrlen := int(binary.NativeEndian.Uint16(hdr[darwinBPFHdrlenOff : darwinBPFHdrlenOff+2]))
	if hdrlen < darwinBPFHdrMin || caplen < 0 {
		return nil, end, false
	}
	start := off + hdrlen
	stop := start + caplen
	if stop > end || start > stop {
		return nil, end, false
	}
	next = off + bpfWordAlign(hdrlen+caplen, darwinBPFAlign)
	if next > end {
		next = end
	}
	return buf[start:stop], next, true
}
