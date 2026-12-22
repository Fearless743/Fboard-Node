package kcp

import (
	"bytes"
	"testing"
	"time"
)

func TestParseFastAckBatchEquivalence(t *testing.T) {
	runCase := func(name string, baseSN uint32, nSegs int, ackedIdx []int, segTS []uint32, acks []ackItem) {
		t.Helper()
		makeKCP := func() *KCP {
			k := NewKCP(1, func(buf []byte, size int) {})
			k.fastresend = 3
			k.snd_una = baseSN
			k.snd_nxt = baseSN + uint32(nSegs)
			for i := 0; i < nSegs; i++ {
				seg := segment{
					sn: baseSN + uint32(i),
					ts: segTS[i],
				}
				k.snd_buf.Push(seg)
			}
			for _, idx := range ackedIdx {
				k.snd_buf.At(idx).acked = 1
			}
			return k
		}

		ref := makeKCP()
		got := makeKCP()

		refTrig := 0
		for _, a := range acks {
			refTrig |= ref.parse_fastack(a.sn, a.ts)
		}
		acksCopy := append([]ackItem(nil), acks...)
		gotTrig := got.parse_fastack_batch(acksCopy)

		if gotTrig != refTrig {
			t.Fatalf("%s: shouldFastAck got=%d want=%d", name, gotTrig, refTrig)
		}
		for i := 0; i < nSegs; i++ {
			rs := ref.snd_buf.At(i)
			gs := got.snd_buf.At(i)
			if gs.acked == 1 {
				continue
			}
			if gs.fastack != rs.fastack {
				t.Fatalf("%s: seg[%d] (sn=%d) fastack got=%d want=%d", name, i, gs.sn, gs.fastack, rs.fastack)
			}
		}
	}

	// Case 1: Coalesced ascending ACKs with holes and mixed timestamps (retransmitted seg).
	segTS := make([]uint32, 64)
	for i := range segTS {
		segTS[i] = 1000 + uint32(i)*2
	}
	segTS[5] = 1050 // retransmitted later
	var acks1 []ackItem
	for i := 10; i < 55; i++ {
		acks1 = append(acks1, ackItem{sn: 100 + uint32(i), ts: segTS[i]})
	}
	runCase("coalesced-ascending", 100, 64, []int{1, 2, 3, 7, 8, 9}, segTS, acks1)

	// Case 2: Unsorted ACKs and wrapped uint32 sequence numbers near 0xFFFFFFFF.
	baseWrap := uint32(0xFFFFFFF0)
	segTS2 := make([]uint32, 32)
	for i := range segTS2 {
		segTS2[i] = 500 + uint32(i)
	}
	acks2 := []ackItem{
		{sn: baseWrap + 20, ts: 520},
		{sn: baseWrap + 12, ts: 512},
		{sn: baseWrap + 25, ts: 525},
		{sn: baseWrap + 15, ts: 515},
		{sn: baseWrap + 22, ts: 510}, // older ts
	}
	runCase("unsorted-wrapped", baseWrap, 32, []int{2, 4, 6}, segTS2, acks2)
}

func TestFECParitySkipAndIdleAutoRestore(t *testing.T) {
	enc := newFECEncoder(10, 3, 0)
	dec := newFECDecoder(10, 3)
	if enc == nil || dec == nil {
		t.Fatal("failed to initialize FEC codec")
	}

	makeDataPkt := func(group, idx int) []byte {
		pkt := make([]byte, fecHeaderSize+2+64)
		for i := fecHeaderSize + 2; i < len(pkt); i++ {
			pkt[i] = byte(group*31 + idx*7 + i)
		}
		return pkt
	}

	// 1. ParitySkip enabled: zero parity emitted, seqids remain aligned so decoder never auto-tunes.
	enc.SetParitySkip(true)
	for g := 0; g < 3; g++ {
		for i := 0; i < 10; i++ {
			pkt := makeDataPkt(g, i)
			ps := enc.encode(pkt, 500)
			if len(ps) != 0 {
				t.Fatalf("group %d shard %d: expected 0 parity shards when skipped, got %d", g, i, len(ps))
			}
			dec.decode(pkt)
			if dec.shouldTune {
				t.Fatalf("group %d shard %d: decoder unexpectedly triggered shouldTune", g, i)
			}
		}
	}

	// 2. Disable ParitySkip: next group must emit full 3 parity shards and recover 3 lost data shards.
	enc.SetParitySkip(false)
	var sent [10][]byte
	var parity [][]byte
	for i := 0; i < 10; i++ {
		pkt := makeDataPkt(3, i)
		parity = enc.encode(pkt, 500)
		sent[i] = append([]byte(nil), pkt...)
	}
	if len(parity) != 3 {
		t.Fatalf("expected 3 parity shards after re-enabling, got %d", len(parity))
	}
	// Drop data shards 1, 4, 7 and feed the remaining 7 data + 3 parity shards.
	var recovered [][]byte
	for i := 0; i < 10; i++ {
		if i == 1 || i == 4 || i == 7 {
			continue
		}
		if r := dec.decode(sent[i]); len(r) > 0 {
			recovered = append(recovered, r...)
		}
	}
	for _, p := range parity {
		if r := dec.decode(p); len(r) > 0 {
			recovered = append(recovered, r...)
		}
	}
	if len(recovered) != 3 {
		t.Fatalf("expected 3 recovered shards, got %d", len(recovered))
	}
	for idx, wantIdx := range []int{1, 4, 7} {
		if !bytes.Equal(recovered[idx][:len(sent[wantIdx])-fecHeaderSize], sent[wantIdx][fecHeaderSize:]) {
			t.Fatalf("recovered shard %d payload mismatch", wantIdx)
		}
	}

	// 3. Idle auto-restore: even while ParitySkip is true, after idleResetMs elapses
	// the very first burst must automatically emit full parity shards.
	enc.SetParitySkip(true)
	enc.SetIdleReset(20 * time.Millisecond)
	// Send one skipped group to arm lastGroupMs.
	for i := 0; i < 10; i++ {
		if ps := enc.encode(makeDataPkt(4, i), 500); len(ps) != 0 {
			t.Fatalf("expected skipped group before idle, got %d parity", len(ps))
		}
	}
	time.Sleep(35 * time.Millisecond)
	var afterIdleParity [][]byte
	for i := 0; i < 10; i++ {
		afterIdleParity = enc.encode(makeDataPkt(5, i), 500)
	}
	if len(afterIdleParity) != 3 {
		t.Fatalf("expected 3 parity shards auto-restored after idle pause, got %d", len(afterIdleParity))
	}
}
