//go:build linux

package rawlink

import (
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSendPacketBatchKernelSendmmsg(t *testing.T) {
	rxConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer rxConn.Close()

	rxAddr := rxConn.LocalAddr().(*net.UDPAddr)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket: %v", err)
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrInet4{Port: rxAddr.Port}
	copy(sa.Addr[:], rxAddr.IP.To4())
	if err := unix.Connect(fd, sa); err != nil {
		t.Fatalf("unix.Connect: %v", err)
	}

	// Send 100 packets (> maxSendmmsgBatch=64) plus an empty slice to verify chunking & skipping.
	const totalPkts = 100
	frames := make([][]byte, 0, totalPkts+1)
	for i := 0; i < totalPkts; i++ {
		if i == 37 {
			frames = append(frames, nil)
		}
		frames = append(frames, []byte(fmt.Sprintf("mmsg-pkt-%03d", i)))
	}

	sent, err := sendPacketBatch(uintptr(fd), nil, frames, nil)
	if err != nil {
		t.Fatalf("sendPacketBatch: %v", err)
	}
	if sent != len(frames) {
		t.Fatalf("sendPacketBatch sent=%d, want %d", sent, len(frames))
	}

	_ = rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	got := make(map[string]bool, totalPkts)
	for i := 0; i < totalPkts; i++ {
		n, _, err := rxConn.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom(%d): %v", i, err)
		}
		got[string(buf[:n])] = true
	}
	for i := 0; i < totalPkts; i++ {
		want := fmt.Sprintf("mmsg-pkt-%03d", i)
		if !got[want] {
			t.Fatalf("missing packet %q", want)
		}
	}
}
