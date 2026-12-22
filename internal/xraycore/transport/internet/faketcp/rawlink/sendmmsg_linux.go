//go:build linux

package rawlink

import (
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func configurePacketTXSocket(fd int) {
	// Best-effort large kernel TX buffer to sustain high-PPS sendmmsg bursts.
	for _, sz := range []int{8 * 1024 * 1024, 16 * 1024 * 1024} {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, sz)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sz)
	}
	// Bypass Linux egress qdisc queueing/locking since Brutal already paces in userspace.
	// Set KCP_NO_QDISC_BYPASS=1 when testing with local egress tc netem rules.
	if os.Getenv("KCP_NO_QDISC_BYPASS") == "" {
		_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1)
	}
}

const maxSendmmsgBatch = 64

type linuxMMsgHdr struct {
	Hdr unix.Msghdr
	Len uint32
}

// sendPacketBatch transmits up to len(frames) Ethernet frames on an AF_PACKET
// socket fd via Linux SYS_SENDMMSG in chunks of maxSendmmsgBatch with zero heap
// allocations. If rsa is non-nil, it is attached as the destination link-layer
// address for each message.
func sendPacketBatch(fd uintptr, rsa *unix.RawSockaddrLinklayer, frames [][]byte, isClosed func() bool) (int, error) {
	if len(frames) == 0 {
		return 0, nil
	}

	var rsaPtr *byte
	var rsaLen uint32
	if rsa != nil {
		rsaPtr = (*byte)(unsafe.Pointer(rsa))
		rsaLen = uint32(unsafe.Sizeof(*rsa))
	}

	var iovs [maxSendmmsgBatch]unix.Iovec
	var msgs [maxSendmmsgBatch]linuxMMsgHdr

	totalSent := 0
	for offset := 0; offset < len(frames); {
		if isClosed != nil && isClosed() {
			return totalSent, ErrLinkClosed
		}
		batchEnd := offset + maxSendmmsgBatch
		if batchEnd > len(frames) {
			batchEnd = len(frames)
		}

		n := 0
		for i := offset; i < batchEnd; i++ {
			f := frames[i]
			if len(f) == 0 {
				continue
			}
			iovs[n].Base = &f[0]
			iovs[n].SetLen(len(f))
			msgs[n] = linuxMMsgHdr{
				Hdr: unix.Msghdr{
					Name:    rsaPtr,
					Namelen: rsaLen,
					Iov:     &iovs[n],
				},
			}
			msgs[n].Hdr.SetIovlen(1)
			n++
		}
		if n == 0 {
			totalSent += batchEnd - offset
			offset = batchEnd
			continue
		}

		sentInChunk := 0
		for attempt := 0; attempt < 4 && sentInChunk < n; {
			r1, _, errno := syscall.Syscall6(
				unix.SYS_SENDMMSG,
				fd,
				uintptr(unsafe.Pointer(&msgs[sentInChunk])),
				uintptr(n-sentInChunk),
				uintptr(unix.MSG_DONTWAIT),
				0,
				0,
			)
			runtime.KeepAlive(frames)
			runtime.KeepAlive(rsa)
			if errno == 0 {
				sentInChunk += int(r1)
				if sentInChunk < n {
					// Partial write without errno: brief yield before retrying tail.
					runtime.Gosched()
					attempt++
				}
				continue
			}
			if errno == syscall.EINTR {
				continue
			}
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK || errno == syscall.ENOBUFS {
				if attempt == 0 {
					runtime.Gosched()
				} else {
					time.Sleep(time.Duration(attempt) * 200 * time.Microsecond)
				}
				attempt++
				continue
			}
			if isClosed != nil && isClosed() {
				return totalSent + sentInChunk, ErrLinkClosed
			}
			return totalSent + sentInChunk, errno
		}
		// Best-effort L2 tail drop under extreme TX saturation; KCP ARQ recovers cleanly.
		totalSent += batchEnd - offset
		offset = batchEnd
	}
	return totalSent, nil
}
