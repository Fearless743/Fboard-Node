package kcp

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net"
	"runtime"
	"testing"
	"time"

	libnetip "github.com/xtaci/xlib-go/net/netip"
)

func TestDynamicFECTierSwitchingAndBurstRecovery(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	dec0 := newFECDecoder(10, 3)
	dec1 := newFECDecoderFixed(20, 8)
	dec2 := newFECDecoderFixed(20, 12)

	makeDataPkt := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+64)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		copy(b[fecPacketHeaderSize+4:], bytes.Repeat([]byte{byte(id)}, 60))
		return b
	}

	encodeGroup := func(tier uint8, count int, baseID int) (dataPkts, parityPkts [][]byte) {
		enc.SetTier(tier)
		for i := 0; i < count; i++ {
			p := makeDataPkt(baseID + i)
			ps := enc.encode(p, 10000)
			dataPkts = append(dataPkts, append([]byte(nil), p...))
			for _, parity := range ps {
				parityPkts = append(parityPkts, append([]byte(nil), parity...))
			}
		}
		return dataPkts, parityPkts
	}

	// 1. Tier 0 (10/3): wire markers must stay exact legacy 0x00f1 / 0x00f2.
	d0, p0 := encodeGroup(0, 10, 100)
	if len(p0) != 3 {
		t.Fatalf("tier 0 parity count = %d, want 3", len(p0))
	}
	if got := binary.LittleEndian.Uint16(d0[0][4:]); got != typeData {
		t.Fatalf("tier 0 data flag = 0x%04x, want 0x%04x", got, typeData)
	}
	if got := binary.LittleEndian.Uint16(p0[0][4:]); got != typeParity {
		t.Fatalf("tier 0 parity flag = 0x%04x, want 0x%04x", got, typeParity)
	}

	// 2. Switch up to Tier 1 (20/8 = 40%): drop a contiguous burst of 8 data packets!
	d1, p1 := encodeGroup(1, 20, 200)
	if len(p1) != 8 {
		t.Fatalf("tier 1 parity count = %d, want 8", len(p1))
	}
	if got := binary.LittleEndian.Uint16(d1[0][4:]); got != (1<<8|typeData) {
		t.Fatalf("tier 1 data flag = 0x%04x, want 0x%04x", got, uint16(1<<8|typeData))
	}

	// 3. Switch up to Tier 2 (20/12 = 60%): drop a contiguous burst of 12 data packets (60% burst loss)!
	d2, p2 := encodeGroup(2, 20, 300)
	if len(p2) != 12 {
		t.Fatalf("tier 2 parity count = %d, want 12", len(p2))
	}
	if got := binary.LittleEndian.Uint16(p2[0][4:]); got != (2<<8|typeParity) {
		t.Fatalf("tier 2 parity flag = 0x%04x, want 0x%04x", got, uint16(2<<8|typeParity))
	}

	// 4. Switch back down to Tier 0 (10/3) and verify clean group size & legacy markers!
	d0b, p0b := encodeGroup(0, 10, 400)
	if len(p0b) != 3 {
		t.Fatalf("tier 0 return parity count = %d, want 3", len(p0b))
	}
	if got := binary.LittleEndian.Uint16(d0b[0][4:]); got != typeData {
		t.Fatalf("tier 0 return data flag = 0x%04x, want 0x%04x", got, typeData)
	}

	// 5. Decode out-of-order across all 3 tiers simultaneously!
	// Drop 3 packets from d0, 8 contiguous packets from d1, 12 contiguous packets from d2, 2 from d0b.
	var rec0, rec1, rec2, rec0b int
	feed := func(dec *fecDecoder, pkts [][]byte, dropCount int) int {
		got := 0
		for i := dropCount; i < len(pkts); i++ {
			r := dec.decode(fecPacket(pkts[i]))
			got += len(r)
			defaultBufferPool.Puts(r)
		}
		return got
	}
	// Interleave Tier 2, Tier 1, Tier 0 to prove cross-tier reordering has zero interference.
	rec2 += feed(dec2, d2, 12)
	rec1 += feed(dec1, d1, 8)
	rec0 += feed(dec0, d0, 3)
	rec2 += feed(dec2, p2, 0)
	rec1 += feed(dec1, p1, 0)
	rec0 += feed(dec0, p0, 0)
	rec0b += feed(dec0, d0b, 2)
	rec0b += feed(dec0, p0b, 0)

	if rec0 != 3 || rec1 != 8 || rec2 != 12 || rec0b != 2 {
		t.Fatalf("recovered counts = (t0=%d, t1=%d, t2=%d, t0b=%d), want (3, 8, 12, 2)", rec0, rec1, rec2, rec0b)
	}
}

func TestDynamicFECBypassMarker0x03F1(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	makeData := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+32)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		return b
	}

	// 1. Legacy mode (bypassMarker=false) at 0% (paritySkip=true): emits 0x00f1.
	enc.SetParitySkip(true)
	enc.SetBypassMarker(false)
	pLegacy := makeData(1)
	if ps := enc.encode(pLegacy, 10000); ps != nil {
		t.Fatalf("expected nil parity when paritySkip=true, got %d", len(ps))
	}
	if got := binary.LittleEndian.Uint16(pLegacy[4:]); got != typeData {
		t.Fatalf("legacy 0%% flag = 0x%04x, want 0x%04x", got, typeData)
	}
	// Finish legacy group so shardCount returns to 0.
	for i := 0; i < 9; i++ {
		_ = enc.encode(makeData(2+i), 10000)
	}

	// 2. Dynamic-FEC mode (bypassMarker=true) at 0%: emits 0x03f1 and keeps shardCount=0.
	enc.SetBypassMarker(true)
	pBypass := makeData(20)
	if ps := enc.encode(pBypass, 10000); ps != nil {
		t.Fatalf("expected nil parity in bypass mode, got %d", len(ps))
	}
	wantBypass := uint16(fecTierBypass)<<8 | typeData
	if got := binary.LittleEndian.Uint16(pBypass[4:]); got != wantBypass {
		t.Fatalf("bypass 0%% flag = 0x%04x, want 0x%04x", got, wantBypass)
	}
	base, tier, ok := parseFECFlag(wantBypass)
	if !ok || base != typeData || tier != fecTierBypass {
		t.Fatalf("parseFECFlag(0x%04x) = (0x%x, %d, %v), want (0xf1, 3, true)", wantBypass, base, tier, ok)
	}

	// 3. Re-enabling FEC takes effect IMMEDIATELY on the very next packet (10/3 -> 0x00f1).
	enc.SetParitySkip(false)
	pBack := makeData(30)
	_ = enc.encode(pBack, 10000)
	if got := binary.LittleEndian.Uint16(pBack[4:]); got != typeData {
		t.Fatalf("re-enabled 10/3 flag = 0x%04x, want 0x%04x", got, typeData)
	}
}

func TestExtendedFECTiers40Shards(t *testing.T) {
	// Verify MinFECParityForConfidence checkpoints.
	for _, tc := range []struct {
		k    int
		loss float64
		conf float64
		maxP int
		want int
	}{
		{40, 0.01, 0.95, 38, 2},
		{40, 0.05, 0.95, 38, 5},
		{40, 0.10, 0.95, 38, 8},
		{40, 0.20, 0.95, 38, 16},
		{40, 0.30, 0.95, 38, 26},
		{40, 0.40, 0.95, 38, 38},
		{1, 0.10, 0.999, 38, 2},
		{1, 0.20, 0.999, 38, 4},
		{1, 0.30, 0.999, 38, 5},
		{1, 0.40, 0.999, 38, 7},
	} {
		if got := MinFECParityForConfidence(tc.k, tc.loss, tc.conf, tc.maxP); got != tc.want {
			t.Fatalf("MinFECParityForConfidence(k=%d, loss=%.2f, conf=%.3f) = %d, want %d", tc.k, tc.loss, tc.conf, got, tc.want)
		}
	}

	// Ensure tier ID 3 (fecTierBypass) is rejected as parity/tailParity.
	if _, _, ok := parseFECFlag(uint16(fecTierBypass)<<8 | typeParity); ok {
		t.Fatal("parseFECFlag must reject 0x03f2")
	}
	if _, _, ok := parseFECFlag(uint16(fecTierBypass)<<8 | typeTailParity); ok {
		t.Fatal("parseFECFlag must reject 0x03f4")
	}

	enc := newFECEncoder(10, 3, 0)
	decs := map[uint8]*fecDecoder{
		4: newFECDecoderFixed(40, 10),
		5: newFECDecoderFixed(40, 18),
		6: newFECDecoderFixed(40, 28),
		7: newFECDecoderFixed(40, 38),
	}
	wantParity := map[uint8]int{4: 10, 5: 18, 6: 28, 7: 38}
	makeData := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+64)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		copy(b[fecPacketHeaderSize+4:], bytes.Repeat([]byte{byte(id)}, 60))
		return b
	}
	groups := make(map[uint8]struct{ data, parity [][]byte })
	for _, tier := range []uint8{4, 5, 6, 7} {
		enc.SetTier(tier)
		var dp, pp [][]byte
		for i := 0; i < 40; i++ {
			p := makeData(int(tier)*100 + i)
			ps := enc.encode(p, 10000)
			dp = append(dp, append([]byte(nil), p...))
			for _, parity := range ps {
				pp = append(pp, append([]byte(nil), parity...))
			}
		}
		if len(pp) != wantParity[tier] {
			t.Fatalf("tier %d parity count = %d, want %d", tier, len(pp), wantParity[tier])
		}
		groups[tier] = struct{ data, parity [][]byte }{dp, pp}
	}

	// Cross-tier out-of-order decoding including a 37-packet burst drop on Tier 7.
	drops := map[uint8]int{4: 10, 5: 18, 6: 28, 7: 37}
	for _, tier := range []uint8{7, 5, 6, 4} {
		g := groups[tier]
		dec := decs[tier]
		rec := 0
		for i := drops[tier]; i < len(g.data); i++ {
			r := dec.decode(fecPacket(g.data[i]))
			rec += len(r)
			defaultBufferPool.Puts(r)
		}
		for _, p := range g.parity {
			r := dec.decode(fecPacket(p))
			rec += len(r)
			defaultBufferPool.Puts(r)
		}
		if rec != drops[tier] {
			t.Fatalf("tier %d recovered %d, want %d", tier, rec, drops[tier])
		}
	}
}

func TestTailParityShortBlockAndSinglePacketRecovery(t *testing.T) {
	makePushPkt := func(id uint32, payloadLen int) []byte {
		b := make([]byte, fecPacketHeaderSize+IKCP_OVERHEAD+payloadLen)
		// KCP header starts immediately after fecPacketHeaderSize (6B FEC hdr + 2B size).
		kcpOff := fecPacketHeaderSize
		binary.LittleEndian.PutUint32(b[kcpOff:], 42)
		b[kcpOff+4] = IKCP_CMD_PUSH
		binary.LittleEndian.PutUint32(b[kcpOff+12:], id)
		binary.LittleEndian.PutUint32(b[kcpOff+20:], uint32(payloadLen))
		for i := 0; i < payloadLen; i++ {
			b[kcpOff+IKCP_OVERHEAD+i] = byte(id + uint32(i))
		}
		return b
	}
	makeACKPkt := func() []byte {
		b := make([]byte, fecPacketHeaderSize+IKCP_OVERHEAD)
		kcpOff := fecPacketHeaderSize
		binary.LittleEndian.PutUint32(b[kcpOff:], 42)
		b[kcpOff+4] = IKCP_CMD_ACK
		binary.LittleEndian.PutUint32(b[kcpOff+20:], 0)
		return b
	}

	// 1. Pure ACK bypasses RS block when tailFlush + bypassMarker are enabled.
	enc := newFECEncoder(10, 3, 0)
	enc.SetBypassMarker(true)
	enc.SetTailFlush(true)
	enc.SetTailLossPermille(400) // 40%
	ack := makeACKPkt()
	if ps := enc.encode(ack, 10000); ps != nil {
		t.Fatalf("expected nil parity for pure ACK")
	}
	if got := binary.LittleEndian.Uint16(ack[4:]); got != (uint16(fecTierBypass)<<8 | typeData) {
		t.Fatalf("pure ACK flag = 0x%04x, want 0x03f1", got)
	}
	if enc.HasPendingTail() {
		t.Fatal("pure ACK must not leave pending tail")
	}

	// 2. Single-packet drop (m=1) recovery on Tier 0 (!fixedTier) without triggering shouldTune.
	p1 := makePushPkt(1, 48)
	_ = enc.encode(p1, 10000)
	tail1 := enc.flushTail(maxPacketSize)
	if len(tail1) < 2 {
		t.Fatalf("expected >=2 tail parity shards for m=1 @40%% loss, got %d", len(tail1))
	}
	dec0 := newFECDecoder(10, 3)
	// Deliver ONLY the tail parity packet (simulate data shard 0 lost!).
	rec := dec0.decode(fecPacket(tail1[0]))
	if dec0.shouldTune {
		t.Fatal("tail parity must not trigger shouldTune on Tier 0 decoder")
	}
	if len(rec) != 1 {
		t.Fatalf("m=1 tail recovery produced %d shards, want 1", len(rec))
	}
	wantPayload := p1[fecHeaderSize:]
	if !bytes.Equal(rec[0][:len(wantPayload)], wantPayload) {
		t.Fatalf("m=1 recovered payload mismatch")
	}
	defaultBufferPool.Puts(rec)
	// Duplicate tail parity must be ignored (no double-decode).
	if dup := dec0.decode(fecPacket(tail1[1])); len(dup) != 0 {
		defaultBufferPool.Puts(dup)
		t.Fatalf("duplicate tail parity re-triggered recovery: %d shards", len(dup))
	}

	// 3. Partial-block (m=9) recovery on Tier 7 (40/38) with 4 dropped data shards!
	enc.SetTier(7)
	enc.SetTailLossPermille(400)
	data9 := make([][]byte, 9)
	for i := 0; i < 9; i++ {
		p := makePushPkt(uint32(100+i), 30+i*5)
		_ = enc.encode(p, 10000)
		data9[i] = append([]byte(nil), p...)
	}
	tail9 := enc.flushTail(maxPacketSize)
	if len(tail9) < 4 {
		t.Fatalf("expected >=4 tail parity shards for m=9 @40%% loss, got %d", len(tail9))
	}
	dec7 := newFECDecoderFixed(40, 38)
	gotRec := 0
	for i := 4; i < 9; i++ {
		r := dec7.decode(fecPacket(data9[i]))
		gotRec += len(r)
		defaultBufferPool.Puts(r)
	}
	for _, tp := range tail9 {
		r := dec7.decode(fecPacket(tp))
		gotRec += len(r)
		defaultBufferPool.Puts(r)
	}
	if gotRec != 4 {
		t.Fatalf("m=9 on 40/38 recovered %d shards, want 4", gotRec)
	}

	// 4. End-to-end 2ms UDPSession tail flush emits typeTailParity automatically.
	c := &capturePacketConn{txCh: make(chan []byte, 32)}
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41000}
	s := newUDPSession(77, 10, 3, nil, c, false, libnetip.AddrInterface{}, nil, raddr, nil)
	defer s.Close()
	s.SetFECBypassMarker(true)
	s.SetFECTailFlush(true)
	s.SetFECTailLossPermille(400)
	s.SetWriteDelay(false)
	if _, err := s.Write([]byte("tiny-http-get-request")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	sawTail := false
	deadline := time.After(250 * time.Millisecond)
	for !sawTail {
		select {
		case pkt := <-c.txCh:
			if len(pkt) >= fecHeaderSize+1 {
				base, _, ok := parseFECFlag(binary.LittleEndian.Uint16(pkt[4:6]))
				if ok && base == typeTailParity {
					sawTail = true
				}
			}
		case <-deadline:
			t.Fatal("timed out waiting for 2ms automatic typeTailParity flush")
		}
	}
}

type capturePacketConn struct {
	txCh chan []byte
}

func (c *capturePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	select {}
}
func (c *capturePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	cp := append([]byte(nil), b...)
	select {
	case c.txCh <- cp:
	default:
	}
	return len(b), nil
}
func (c *capturePacketConn) Close() error                       { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *capturePacketConn) SetDeadline(time.Time) error        { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error    { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error   { return nil }

func TestFECDecoderLargeTierNoUnboundedInversionCache(t *testing.T) {
	enc := newFECEncoder(40, 32, 0)
	dec := newFECDecoderFixed(40, 32)
	if enc == nil || dec == nil {
		t.Fatal("failed to allocate 40/32 FEC encoder/decoder")
	}

	makeDataPkt := func(id int) []byte {
		b := make([]byte, fecPacketHeaderSize+64)
		binary.LittleEndian.PutUint32(b[fecPacketHeaderSize:], uint32(id))
		copy(b[fecPacketHeaderSize+4:], bytes.Repeat([]byte{byte(id)}, 60))
		return b
	}

	rng := rand.New(rand.NewSource(42))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	const blocks = 150
	for blk := 0; blk < blocks; blk++ {
		dataPkts := make([][]byte, 40)
		var parityPkts [][]byte
		for i := 0; i < 40; i++ {
			p := makeDataPkt(blk*40 + i)
			ps := enc.encode(p, 10000)
			dataPkts[i] = append([]byte(nil), p...)
			for _, q := range ps {
				parityPkts = append(parityPkts, append([]byte(nil), q...))
			}
		}
		if len(parityPkts) != 32 {
			t.Fatalf("block %d parity count=%d, want 32", blk, len(parityPkts))
		}
		perm := rng.Perm(40)
		dropped := make(map[int]bool, 10)
		for _, idx := range perm[:10] {
			dropped[idx] = true
		}
		recovered := 0
		for i := 0; i < 40; i++ {
			if dropped[i] {
				continue
			}
			r := dec.decode(fecPacket(dataPkts[i]))
			recovered += len(r)
			defaultBufferPool.Puts(r)
		}
		for i := 0; i < 10; i++ {
			r := dec.decode(fecPacket(parityPkts[i]))
			recovered += len(r)
			defaultBufferPool.Puts(r)
		}
		if recovered != 10 {
			t.Fatalf("block %d recovered %d shards, want 10", blk, recovered)
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(dec)
	runtime.KeepAlive(enc)

	var inuseGrowth, objGrowth int64
	if after.HeapInuse > before.HeapInuse {
		inuseGrowth = int64(after.HeapInuse - before.HeapInuse)
	}
	if after.HeapObjects > before.HeapObjects {
		objGrowth = int64(after.HeapObjects - before.HeapObjects)
	}
	if inuseGrowth > 5*1024*1024 || objGrowth > 20000 {
		t.Fatalf("expected bounded heap for 40/32 RS decoder without inversion cache, got HeapInuse+%d B, HeapObjects+%d",
			inuseGrowth, objGrowth)
	}
}
