//go:build linux && !pcap

package rawlink

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

// buildAFPacketBPF converts the shared Fake-TCP flow cBPF program into the
// Linux struct sock_filter representation for SO_ATTACH_FILTER.
func buildAFPacketBPF(spec FilterSpec) []unix.SockFilter {
	prog := buildFlowBPF(spec)
	f := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		f[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	return f
}

const (
	tpacketBlockSize       = 65536 // 64 KiB per TPACKET_V3 block
	tpacketBlockNr         = 256   // 256 * 64 KiB = 16 MiB zero-copy mmap RX ring
	tpacketFallbackBlockNr = 64    // 4 MiB fallback for constrained-memory hosts
	tpacketFrameSize       = 8192  // matches 8192B GRO snaplen
	tpacketRetireMs        = 1     // 1ms retire timeout: crisp ACK latency + high-PPS batching
)

type afPacketLink struct {
	fd      int
	ifindex int
	rxBuf   [8192]byte

	// Optional TPACKET_V3 zero-copy mmap RX ring (nil if kernel fell back to recvfrom).
	ring        []byte
	blockNr     int
	curBlock    int
	blockActive bool
	curPktIdx   uint32
	curPktCount uint32
	curPktOff   uint32

	readMu  sync.Mutex
	closeMu sync.Mutex
	closed  atomic.Bool
}

// OpenLive opens a pure-Go zero-CGO Linux AF_PACKET raw Ethernet socket with a
// kernel-attached cBPF filter, TPACKET_V3 zero-copy mmap RX ring (with automatic
// fallback to recvfrom), and 8MB socket buffers.
func OpenLive(ifaceName string, spec FilterSpec) (RawLink, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
	}

	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		return nil, fmt.Errorf("AF_PACKET socket: %w", err)
	}
	ok := false
	var ring []byte
	defer func() {
		if !ok {
			if ring != nil {
				_ = unix.Munmap(ring)
			}
			_ = unix.Close(fd)
		}
	}()

	// Attach kernel cBPF filter BEFORE binding so unrelated traffic never enters the ring.
	prog := buildAFPacketBPF(spec)
	fprog := unix.SockFprog{
		Len:    uint16(len(prog)),
		Filter: &prog[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return nil, fmt.Errorf("SO_ATTACH_FILTER: %w", err)
	}

	// Best-effort TPACKET_V3 zero-copy mmap RX ring (16 MiB primary, 4 MiB fallback).
	var ringBlockNr int
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V3); err == nil {
		for _, nr := range []int{tpacketBlockNr, tpacketFallbackBlockNr} {
			req := unix.TpacketReq3{
				Block_size:     tpacketBlockSize,
				Block_nr:       uint32(nr),
				Frame_size:     tpacketFrameSize,
				Frame_nr:       uint32(nr * (tpacketBlockSize / tpacketFrameSize)),
				Retire_blk_tov: tpacketRetireMs,
			}
			if err := unix.SetsockoptTpacketReq3(fd, unix.SOL_PACKET, unix.PACKET_RX_RING, &req); err == nil {
				if mapped, err := unix.Mmap(fd, 0, tpacketBlockSize*nr, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
					ring = mapped
					ringBlockNr = nr
					break
				}
			}
		}
	}

	configurePacketTXSocket(fd)
	if ring == nil {
		for _, sz := range []int{8 * 1024 * 1024, 16 * 1024 * 1024} {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, sz)
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, sz)
		}
		// Bounded recv timeout so Close() promptly unblocks fallback ZeroCopyReadPacketData.
		tv := unix.Timeval{Sec: 0, Usec: 100_000}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, fmt.Errorf("SO_RCVTIMEO: %w", err)
		}
	}

	sll := unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, &sll); err != nil {
		return nil, fmt.Errorf("AF_PACKET bind(%q): %w", ifaceName, err)
	}

	ok = true
	return &afPacketLink{
		fd:      fd,
		ifindex: iface.Index,
		ring:    ring,
		blockNr: ringBlockNr,
	}, nil
}

func (a *afPacketLink) readTpacketV3() ([]byte, error) {
	pollFds := [1]unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}}
	for {
		if a.closed.Load() {
			return nil, io.EOF
		}

		a.readMu.Lock()
		if a.closed.Load() || a.ring == nil {
			a.readMu.Unlock()
			return nil, io.EOF
		}

		// If the previous block's last packet was already consumed by caller, return it to kernel.
		if a.blockActive && a.curPktIdx >= a.curPktCount {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
			a.curBlock = (a.curBlock + 1) % a.blockNr
			a.blockActive = false
		}

		if !a.blockActive {
			blkOff := a.curBlock * tpacketBlockSize
			statusPtr := (*uint32)(unsafe.Pointer(&a.ring[blkOff+8]))
			status := atomic.LoadUint32(statusPtr)
			if (status & unix.TP_STATUS_USER) == 0 {
				a.readMu.Unlock()
				_, err := unix.Poll(pollFds[:], 100)
				if err != nil && err != unix.EINTR {
					if a.closed.Load() {
						return nil, io.EOF
					}
					return nil, err
				}
				continue
			}
			numPkts := binary.LittleEndian.Uint32(a.ring[blkOff+12 : blkOff+16])
			firstOff := binary.LittleEndian.Uint32(a.ring[blkOff+16 : blkOff+20])
			if numPkts == 0 || firstOff >= tpacketBlockSize {
				atomic.StoreUint32(statusPtr, unix.TP_STATUS_KERNEL)
				a.curBlock = (a.curBlock + 1) % a.blockNr
				a.readMu.Unlock()
				continue
			}
			a.blockActive = true
			a.curPktIdx = 0
			a.curPktCount = numPkts
			a.curPktOff = firstOff
		}

		blkOff := a.curBlock * tpacketBlockSize
		pktBase := blkOff + int(a.curPktOff)
		if pktBase+int(unsafe.Sizeof(unix.Tpacket3Hdr{})) > blkOff+tpacketBlockSize {
			// Malformed block offset: retire block safely.
			a.curPktIdx = a.curPktCount
			a.readMu.Unlock()
			continue
		}
		hdr := (*unix.Tpacket3Hdr)(unsafe.Pointer(&a.ring[pktBase]))
		snapLen := int(hdr.Snaplen)
		macOff := int(hdr.Mac)
		nextOff := hdr.Next_offset

		a.curPktIdx++
		if nextOff == 0 {
			a.curPktIdx = a.curPktCount
		} else {
			a.curPktOff += nextOff
		}

		dataStart := pktBase + macOff
		dataEnd := dataStart + snapLen
		if dataStart < pktBase || dataEnd > blkOff+tpacketBlockSize || snapLen <= 0 {
			a.readMu.Unlock()
			continue
		}
		// Copy into reusable rxBuf only if Close() could unmap? No: readMu guards Munmap and
		// copying <=1514B into rxBuf guarantees 100% memory safety even if caller holds slice
		// across concurrent Close() while still avoiding all per-packet syscalls!
		if snapLen > len(a.rxBuf) {
			snapLen = len(a.rxBuf)
			dataEnd = dataStart + snapLen
		}
		copy(a.rxBuf[:snapLen], a.ring[dataStart:dataEnd])
		a.readMu.Unlock()
		return a.rxBuf[:snapLen], nil
	}
}

func (a *afPacketLink) ZeroCopyReadPacketData() ([]byte, error) {
	if a.ring != nil {
		return a.readTpacketV3()
	}
	bufPtr := uintptr(unsafe.Pointer(&a.rxBuf[0]))
	bufLen := uintptr(len(a.rxBuf))
	for {
		if a.closed.Load() {
			return nil, io.EOF
		}
		n, _, errno := syscall.Syscall6(unix.SYS_RECVFROM, uintptr(a.fd), bufPtr, bufLen, 0, 0, 0)
		if errno == 0 {
			return a.rxBuf[:n], nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return nil, io.EOF
		}
		return nil, errno
	}
}

func (a *afPacketLink) WritePacketData(data []byte) error {
	if a.closed.Load() {
		return ErrLinkClosed
	}
	// AF_PACKET sendto is thread-safe in the kernel, but keep writeMu minimal or
	// directly use raw syscall without allocating a Sockaddr interface!
	var rsa unix.RawSockaddrLinklayer
	rsa.Family = unix.AF_PACKET
	rsa.Ifindex = int32(a.ifindex)
	rsaPtr := uintptr(unsafe.Pointer(&rsa))
	rsaLen := uintptr(unsafe.Sizeof(rsa))

	var dataPtr uintptr
	if len(data) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&data[0]))
	}

	for attempt := 0; attempt < 4; attempt++ {
		_, _, errno := syscall.Syscall6(
			unix.SYS_SENDTO,
			uintptr(a.fd),
			dataPtr,
			uintptr(len(data)),
			uintptr(unix.MSG_DONTWAIT),
			rsaPtr,
			rsaLen,
		)
		if errno == 0 {
			return nil
		}
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
			if attempt == 0 {
				runtime.Gosched()
			} else {
				time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
			}
			continue
		}
		if errno == syscall.EINTR {
			continue
		}
		if a.closed.Load() {
			return ErrLinkClosed
		}
		return errno
	}
	// Best-effort L2 tail drop under extreme TX saturation; KCP ARQ recovers cleanly.
	return nil
}

func (a *afPacketLink) WritePacketBatch(frames [][]byte) (int, error) {
	if a.closed.Load() {
		return 0, ErrLinkClosed
	}
	rsa := unix.RawSockaddrLinklayer{
		Family:  unix.AF_PACKET,
		Ifindex: int32(a.ifindex),
	}
	return sendPacketBatch(uintptr(a.fd), &rsa, frames, a.closed.Load)
}

func (a *afPacketLink) Close() error {
	a.closeMu.Lock()
	defer a.closeMu.Unlock()
	if a.closed.Swap(true) {
		return nil
	}
	a.readMu.Lock()
	if a.ring != nil {
		_ = unix.Munmap(a.ring)
		a.ring = nil
	}
	a.readMu.Unlock()
	return unix.Close(a.fd)
}
