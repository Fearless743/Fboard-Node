package kcp

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	libnetip "github.com/xtaci/xlib-go/net/netip"
)

func TestSenderQueueCapBackpressureAndTelemetry(t *testing.T) {
	c := &blockingPacketConn{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	s := newUDPSession(1, 0, 0, nil, c, false, libnetip.AddrInterface{}, nil, raddr, nil)
	defer s.Close()

	s.SetNoDelay(1, 10, 2, 1)
	s.SetWindowSize(128, 128)
	s.SetWriteDelay(false)
	s.SetSenderQueueCap(4)

	// Push 4 packets straight into sender.queue (occupies the cap without blocking on write).
	for range 4 {
		buf := defaultBufferPool.Get()[:IKCP_OVERHEAD]
		if !s.sender.queue.push(sendRequest{buffer: buf}) {
			t.Fatal("failed to seed sender.queue")
		}
	}

	if got := s.GetTelemetry().SenderQueueLen; got != 4 {
		t.Fatalf("SenderQueueLen=%d, want 4", got)
	}

	// WriteBuffers must refuse immediately when sender.queue is at cap.
	if _, ok := s.writeBuffersLocked([][]byte{[]byte("blocked")}); ok {
		t.Fatal("writeBuffersLocked accepted data while sender.queue was at cap")
	}

	// Concurrent Write must block until sender.queue drains below cap.
	writeDone := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte("hello"))
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		t.Fatalf("Write returned prematurely before queue drained: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	// Release blocking conn and kick sender to drain sender.queue.
	close(c.release)
	s.kickSender()

	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("Write failed after queue drained: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Write remained blocked after sender.queue drained")
	}
}

func TestFastAckMaxStep(t *testing.T) {
	run := func(maxStep uint32) uint32 {
		k := NewKCP(1, func([]byte, int) {})
		k.fastresend = 3
		k.fastAckMaxStep = maxStep
		for sn := uint32(0); sn < 10; sn++ {
			seg := segment{conv: 1, cmd: IKCP_CMD_PUSH, sn: sn, ts: 100}
			k.snd_buf.Push(seg)
		}
		k.snd_una = 0
		k.snd_nxt = 10

		acks := make([]ackItem, 0, 9)
		for sn := uint32(1); sn < 10; sn++ {
			acks = append(acks, ackItem{sn: sn, ts: 100})
		}
		k.parse_fastack_batch(acks)
		return k.snd_buf.At(0).fastack
	}

	if got := run(0); got != 9 {
		t.Fatalf("default fastAckMaxStep=0: fastack=%d, want 9", got)
	}
	if got := run(1); got != 1 {
		t.Fatalf("fastAckMaxStep=1: fastack=%d, want 1", got)
	}
}

func TestEarlyRetransmitTailOnlyWhenFastAckCapped(t *testing.T) {
	run := func(bufLen int, maxStep uint32) int {
		sent := 0
		k := NewKCP(1, func([]byte, int) { sent++ })
		k.nodelay = 1
		k.fastresend = 3
		k.fastAckMaxStep = maxStep
		k.rx_rto = 1000
		now := currentMs()
		for sn := uint32(0); sn < uint32(bufLen); sn++ {
			seg := segment{
				conv:     1,
				cmd:      IKCP_CMD_PUSH,
				sn:       sn,
				xmit:     1,
				rto:      1000,
				resendts: now + 5000,
				data:     []byte("x"),
			}
			if sn == 0 {
				seg.fastack = 1
			}
			k.snd_buf.Push(seg)
		}
		k.snd_una = 0
		k.snd_nxt = uint32(bufLen)
		k.flush(IKCP_FLUSH_FULL)
		return sent
	}

	if got := run(20, 1); got != 0 {
		t.Fatalf("mid-bulk with fastAckMaxStep=1: expected 0 early retransmits, got %d", got)
	}
	if got := run(3, 1); got != 1 {
		t.Fatalf("tail (bufLen=3) with fastAckMaxStep=1: expected 1 early retransmit, got %d", got)
	}
	if got := run(20, 0); got != 1 {
		t.Fatalf("default fastAckMaxStep=0: expected 1 early retransmit, got %d", got)
	}
}

func TestDuplicateACKIdempotentWhenFastAckCapped(t *testing.T) {
	k := NewKCP(7, func([]byte, int) {})
	k.nodelay = 1
	k.fastresend = 3
	k.fastAckMaxStep = 1
	for sn := uint32(0); sn < 3; sn++ {
		k.snd_buf.Push(segment{conv: 7, cmd: IKCP_CMD_PUSH, sn: sn, ts: 100})
	}
	k.snd_una = 0
	k.snd_nxt = 3

	var pkt [IKCP_OVERHEAD]byte
	binary.LittleEndian.PutUint32(pkt[0:4], 7)     // conv
	pkt[4] = IKCP_CMD_ACK                          // cmd
	pkt[5] = 0                                     // frg
	binary.LittleEndian.PutUint16(pkt[6:8], 128)   // wnd
	binary.LittleEndian.PutUint32(pkt[8:12], 100)  // ts
	binary.LittleEndian.PutUint32(pkt[12:16], 1)   // sn = 1
	binary.LittleEndian.PutUint32(pkt[16:20], 0)   // una = 0
	binary.LittleEndian.PutUint32(pkt[20:24], 0)   // len = 0

	if ret := k.Input(pkt[:], IKCP_PACKET_REGULAR, false); ret != 0 {
		t.Fatalf("first ACK Input failed: %d", ret)
	}
	if ret := k.Input(pkt[:], IKCP_PACKET_REGULAR, false); ret != 0 {
		t.Fatalf("second ACK Input failed: %d", ret)
	}
	if got := k.snd_buf.At(0).fastack; got != 1 {
		t.Fatalf("duplicate ACK with fastAckMaxStep=1 incremented seg 0 fastack to %d, want 1", got)
	}
}
