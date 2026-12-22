package kcp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libnetip "github.com/xtaci/xlib-go/net/netip"
)

func TestHARQNackCodec(t *testing.T) {
	pkt := EncodeHARQNackOOB(4, 123456, 3)
	tier, shardID, missing, ok := DecodeHARQNackOOB(pkt[:])
	if !ok || tier != 4 || shardID != 123456 || missing != 3 {
		t.Fatalf("DecodeHARQNackOOB = (%d, %d, %d, %v), want (4, 123456, 3, true)", tier, shardID, missing, ok)
	}
	if _, _, _, ok := DecodeHARQNackOOB(pkt[:6]); ok {
		t.Fatal("expected short packet rejection")
	}
	bad := pkt
	bad[3] = fecTierBypass
	if _, _, _, ok := DecodeHARQNackOOB(bad[:]); ok {
		t.Fatal("expected bypass tier rejection")
	}
	bad = pkt
	bad[8], bad[9] = 0, 0
	if _, _, _, ok := DecodeHARQNackOOB(bad[:]); ok {
		t.Fatal("expected zero missing count rejection")
	}
}

func TestHARQEncoderPrefersUnsentParityAndDecodes(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	enc.SetHARQEnabled(true)
	enc.SetHARQSentParityHint(1) // simulate only parity #0 sent initially, #1 and #2 pruned

	dec := newFECDecoderFixed(10, 3)

	var dataPkts [][]byte
	var parityPkts [][]byte
	for i := 0; i < 10; i++ {
		b := make([]byte, fecHeaderSize+64)
		binary.LittleEndian.PutUint16(b[fecHeaderSize:], uint16(64))
		copy(b[fecHeaderSize+2:], bytes.Repeat([]byte{byte(i + 1)}, 62))
		ps := enc.encode(b, 10000)
		dataPkts = append(dataPkts, append([]byte(nil), b...))
		if ps != nil {
			for _, p := range ps {
				parityPkts = append(parityPkts, append([]byte(nil), p...))
			}
		}
	}
	if len(parityPkts) != 3 {
		t.Fatalf("expected 3 parity shards, got %d", len(parityPkts))
	}

	// Receiver drops data[0], data[1], data[2] and only parity[0] arrived -> still short 2 shards!
	for i := 3; i < 10; i++ {
		if r := dec.decode(fecPacket(dataPkts[i])); len(r) > 0 {
			t.Fatalf("unexpected early decode at data[%d]", i)
		}
	}
	if r := dec.decode(fecPacket(parityPkts[0])); len(r) > 0 {
		t.Fatal("unexpected decode with only 8/10 shards")
	}

	// Tail NACK after idle wait requests 2 missing shards.
	reqs := dec.collectHARQNacks(0, currentMs()+harqTailWaitMs+5, 100, true, nil)
	if len(reqs) != 1 || reqs[0].shardID != 0 || reqs[0].missing != 2 {
		t.Fatalf("unexpected NACK reqs: %+v", reqs)
	}
	// Cooldown blocks immediate duplicate NACK.
	if dup := dec.collectHARQNacks(0, currentMs()+harqTailWaitMs+10, 100, true, nil); len(dup) != 0 {
		t.Fatalf("expected cooldown to suppress duplicate NACK, got %+v", dup)
	}

	// Sender pulls 2 repair shards: MUST start at parity #1 and #2 (unsent ones) and tag 0x00f5!
	repairs := enc.harqTakeRepairs(0, 0, int(reqs[0].missing))
	if len(repairs) != 2 {
		t.Fatalf("expected 2 HARQ repairs, got %d", len(repairs))
	}
	for idx, rep := range repairs {
		flag := binary.LittleEndian.Uint16(rep[4:6])
		if flag != typeHARQParity {
			t.Fatalf("repair[%d] flag = 0x%04x, want 0x%04x", idx, flag, typeHARQParity)
		}
		wantSeq := uint32(10 + 1 + idx) // parity #1, #2
		if gotSeq := binary.LittleEndian.Uint32(rep[0:4]); gotSeq != wantSeq {
			t.Fatalf("repair[%d] seqid = %d, want %d (unsent parity first)", idx, gotSeq, wantSeq)
		}
	}

	// Feed repairs into decoder: recovers all 3 lost data packets cleanly!
	var recovered int
	for _, rep := range repairs {
		r := dec.decode(fecPacket(rep))
		recovered += len(r)
		defaultBufferPool.Puts(r)
	}
	if recovered != 3 {
		t.Fatalf("recovered %d packets via RS-HARQ, want 3", recovered)
	}
	// Group parity pool is now exhausted; further NACKs must not spam duplicates.
	if extra := enc.harqTakeRepairs(0, 0, 2); len(extra) != 0 {
		t.Fatalf("expected nil repairs after pool exhausted, got %d", len(extra))
	}
}

func TestHARQTailParityRepairAndBounds(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	enc.SetHARQEnabled(true)
	enc.SetTailFlush(true)
	enc.SetTailLossPermille(200)

	dec := newFECDecoderFixed(10, 3)

	var dataPkts [][]byte
	for i := 0; i < 3; i++ {
		b := make([]byte, fecHeaderSize+48)
		binary.LittleEndian.PutUint16(b[fecHeaderSize:], uint16(48))
		copy(b[fecHeaderSize+2:], bytes.Repeat([]byte{byte(0xA0 + i)}, 46))
		_ = enc.encode(b, 10000)
		dataPkts = append(dataPkts, append([]byte(nil), b...))
	}
	tailPS := enc.flushTail(maxPacketSize)
	if len(tailPS) < 2 {
		t.Fatalf("expected >=2 tail parity shards, got %d", len(tailPS))
	}
	// Receiver loses data[0] and data[1]; only data[2] and tailPS[0] arrive.
	if r := dec.decode(fecPacket(dataPkts[2])); len(r) > 0 {
		t.Fatal("unexpected early decode")
	}
	if r := dec.decode(fecPacket(tailPS[0])); len(r) > 0 {
		t.Fatal("unexpected early decode with 2/3 shards")
	}
	repairs := enc.harqTakeRepairs(0, 0, 10) // ask > harqMaxPerNack
	if len(repairs) > harqMaxPerNack || len(repairs) == 0 {
		t.Fatalf("expected capped repairs in [1, %d], got %d", harqMaxPerNack, len(repairs))
	}
	if flag := binary.LittleEndian.Uint16(repairs[0][4:6]); flag != typeHARQTailParity {
		t.Fatalf("tail repair flag = 0x%04x, want 0x%04x", flag, typeHARQTailParity)
	}
	var recovered int
	for _, rep := range repairs {
		r := dec.decode(fecPacket(rep))
		recovered += len(r)
		defaultBufferPool.Puts(r)
	}
	if recovered != 2 {
		t.Fatalf("tail HARQ recovered %d, want 2", recovered)
	}
}

// simulatedLossyPacketConn emulates a high-latency lossy link (e.g. sb 130ms RTT,
// selective initial parity drop to simulate FEC under-provisioning on bursts).
type simulatedLossyPacketConn struct {
	mu       sync.Mutex
	peer     *simulatedLossyPacketConn
	rxCh     chan []byte
	closed   bool
	local    net.Addr
	rtt      time.Duration
	dropFn   func(pkt []byte) bool
	harqSent atomic.Uint64
}

func newLossyPair(rtt time.Duration, dropFn func(pkt []byte) bool) (*simulatedLossyPacketConn, *simulatedLossyPacketConn) {
	a := &simulatedLossyPacketConn{
		rxCh:   make(chan []byte, 4096),
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001},
		rtt:    rtt,
		dropFn: dropFn,
	}
	b := &simulatedLossyPacketConn{
		rxCh:   make(chan []byte, 4096),
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002},
		rtt:    rtt,
		dropFn: dropFn,
	}
	a.peer, b.peer = b, a
	return a, b
}

func (c *simulatedLossyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-c.rxCh
	if !ok {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, pkt)
	return n, c.peer.local, nil
}

func (c *simulatedLossyPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	closed := c.closed
	var drop bool
	if len(cp) >= 6 {
		flag := binary.LittleEndian.Uint16(cp[4:6]) & 0x00ff
		switch flag {
		case typeHARQParity, typeHARQTailParity:
			c.harqSent.Add(1)
		case typeOOB:
		default:
			if c.dropFn != nil {
				drop = c.dropFn(cp)
			}
		}
	}
	delay := c.rtt / 2
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if drop {
		return len(p), nil
	}
	time.AfterFunc(delay, func() {
		c.peer.mu.Lock()
		if !c.peer.closed {
			select {
			case c.peer.rxCh <- cp:
			default:
			}
		}
		c.peer.mu.Unlock()
	})
	return len(p), nil
}

func (c *simulatedLossyPacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.rxCh)
	}
	c.mu.Unlock()
	return nil
}
func (c *simulatedLossyPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *simulatedLossyPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *simulatedLossyPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *simulatedLossyPacketConn) SetWriteDeadline(time.Time) error { return nil }

func runHARQTailDropSim(t *testing.T, enableHARQ bool) (p50, p95, maxLat time.Duration, harqStats HARQStats) {
	t.Helper()
	// Deterministic tail-loss test: 120ms RTT. Drop initial parity + data shard idx 8,9
	// once per RS(10,3) group (classic burst tail drop where KCP fastresend=3 cannot trigger).
	var mu sync.Mutex
	dropped := make(map[uint32]bool)
	ca, cb := newLossyPair(120*time.Millisecond, nil)
	cb.dropFn = func(pkt []byte) bool {
		flag := binary.LittleEndian.Uint16(pkt[4:6]) & 0x00ff
		if flag == typeParity {
			return true
		}
		seq := binary.LittleEndian.Uint32(pkt[0:4])
		idx := seq % 13
		if idx == 8 || idx == 9 {
			mu.Lock()
			first := !dropped[seq]
			dropped[seq] = true
			mu.Unlock()
			return first
		}
		return false
	}
	defer ca.Close()
	defer cb.Close()

	srvConn := newUDPSession(77, 10, 3, nil, cb, false, libnetip.AddrInterface{}, nil, ca.local, nil)
	defer srvConn.Close()
	cliConn := newUDPSession(77, 10, 3, nil, ca, false, libnetip.AddrInterface{}, nil, cb.local, nil)
	defer cliConn.Close()

	for _, s := range []*UDPSession{srvConn, cliConn} {
		s.SetNoDelay(1, 10, 3, 1)
		s.SetMinRTOMarginPct(100)
		s.SetFastAckMaxStep(1)
		s.SetACKNoDelay(true)
		s.SetStreamMode(true)
		s.SetWriteDelay(false)
		s.SetWindowSize(256, 256)
		s.SetHARQEnabled(enableHARQ)
	}

	const respSize = 10 * 1300
	go func() {
		req := make([]byte, 16)
		resp := bytes.Repeat([]byte("R"), respSize)
		for {
			n, err := srvConn.Read(req)
			if err != nil || n == 0 {
				return
			}
			_, _ = srvConn.Write(resp)
		}
	}()

	const trials = 8
	lats := make([]time.Duration, 0, trials)
	buf := make([]byte, respSize)
	for i := 0; i < trials; i++ {
		t0 := time.Now()
		_, err := cliConn.Write([]byte(fmt.Sprintf("REQ%013d", i)))
		if err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got := 0
		for got < respSize {
			_ = cliConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := cliConn.Read(buf[got:])
			if err != nil {
				t.Fatalf("read %d (got %d): %v", i, got, err)
			}
			got += n
		}
		lats = append(lats, time.Since(t0))
	}
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	p50 = lats[len(lats)/2]
	p95 = lats[int(float64(len(lats)-1)*0.95)]
	maxLat = lats[len(lats)-1]
	return p50, p95, maxLat, srvConn.HARQStats()
}

func TestHARQLatencyImprovementOverPureKCPARQ(t *testing.T) {
	p50Off, p95Off, maxOff, _ := runHARQTailDropSim(t, false)
	p50On, p95On, maxOn, st := runHARQTailDropSim(t, true)
	t.Logf("120ms RTT deterministic tail drop (idx 8,9 + initial parity): HARQ=OFF p50=%v p95=%v max=%v | HARQ=ON p50=%v p95=%v max=%v | stats=%+v",
		p50Off.Round(time.Millisecond), p95Off.Round(time.Millisecond), maxOff.Round(time.Millisecond),
		p50On.Round(time.Millisecond), p95On.Round(time.Millisecond), maxOn.Round(time.Millisecond), st)
	if st.RepairedPkts == 0 || st.NacksReceived == 0 {
		t.Fatalf("expected RS-HARQ to trigger repairs, got stats=%+v", st)
	}
	if p50On >= p50Off {
		t.Fatalf("expected HARQ p50 (%v) < ARQ-only p50 (%v)", p50On, p50Off)
	}
	_ = rand.New
}
