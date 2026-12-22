// The MIT License (MIT)
//
// Copyright (c) 2015 xtaci
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// THE GENERALIZED REED-SOLOMON FEC SCHEME
//
// Encoding:
// -----------
// Message:         | M1 | M2 | M3 | M4 |
// Generate Parity: | P1 | P2 |
// Encoded Codeword:| M1 | M2 | M3 | M4 | P1 | P2 |
//
// Decoding with Erasures:
// ------------------------
// Received:        | M1 | ?? | M3 | M4 | P1 | ?? |
// Erasures:        |    | E1 |    |    |    | E2 |
// Syndromes:       S1, S2, ...
// Error Locator:   Λ(x) = ...
// Correct Erasures: Determine values for E1 (M2) and E2 (P2).
// Corrected:       | M1 | M2 | M3 | M4 | P1 | P2 |

package kcp

import (
	"encoding/binary"
	"math"
	"sync/atomic"
	"time"

	"github.com/klauspost/reedsolomon"
)

// FEC (Forward Error Correction) protocol constants
const (
	fecHeaderSize     = 6    // FEC header: seqid(4B) + type(2B)
	typeData          = 0xf1 // FEC packet type: data shard
	typeParity        = 0xf2 // FEC packet type: parity shard
	typeOOB           = 0xf3 // FEC packet type: out-of-band (unreliable)
	typeTailParity     = 0xf4 // FEC packet type: shortened-RS tail-closing parity shard (byte 6 = actualData)
	typeHARQParity     = 0xf5 // FEC packet type: HARQ repair parity shard (non-prunable)
	typeHARQTailParity = 0xf6 // FEC packet type: HARQ repair shortened-RS tail parity shard (non-prunable)
	maxDynamicFECTier  = 7    // 0=base, 1=20/8, 2=20/12, 3=bypass(0x03f1), 4=40/10, 5=40/18, 6=40/28, 7=40/38
	fecTierBypass     = 3    // 0x03f1: explicit 0% FEC data packet (receiver skips fecDecoder completely)
	maxShardSets      = 3    // discard sets more than this many shard-set intervals behind the newest
	fecRingSlots      = 8    // fixed power-of-2 ring slots (covers maxShardSets+1=4 active groups with zero map hashing)
	fecRingMask       = fecRingSlots - 1
)

// DynamicFECTierShards returns the (dataShards, parityShards) geometry for a
// dynamic FEC tier ID:
//   - 1 = 20/8 (40%), 2 = 20/12 (60%)
//   - 4 = 40/10 (25%), 5 = 40/18 (45%), 6 = 40/28 (70%), 7 = 40/38 (95%)
//
// Tier 0 uses the session's base configured shards (typically 10/3 [30%]).
// Tier ID 3 is reserved for explicit 0% bypass packets (0x03f1).
func DynamicFECTierShards(tier uint8) (dataShards, parityShards int, ok bool) {
	switch tier {
	case 1:
		return 20, 8, true
	case 2:
		return 20, 12, true
	case 4:
		return 40, 10, true
	case 5:
		return 40, 18, true
	case 6:
		return 40, 28, true
	case 7:
		return 40, 38, true
	default:
		return 0, 0, false
	}
}

// MinFECParityForConfidence returns the smallest parity shard count p in [0, maxP]
// such that P(Binomial(k+p, 1-loss) >= k) >= conf, using exact log-space binomial probabilities.
func MinFECParityForConfidence(k int, loss float64, conf float64, maxP int) int {
	if k <= 0 || maxP <= 0 || loss < 0.005 {
		return 0
	}
	if loss > 0.75 {
		loss = 0.75
	}
	if conf < 0.5 {
		conf = 0.5
	} else if conf > 0.9999 {
		conf = 0.9999
	}
	q := 1.0 - loss
	logP := math.Log(loss)
	logQ := math.Log(q)
	for p := 1; p <= maxP; p++ {
		n := k + p
		lgN1, _ := math.Lgamma(float64(n) + 1.0)
		// Sum P(X = j) for j = k..n (or 1 - sum for j = 0..k-1 when shorter).
		var surv float64
		if p < k {
			for j := k; j <= n; j++ {
				lgJ1, _ := math.Lgamma(float64(j) + 1.0)
				lgNJ1, _ := math.Lgamma(float64(n-j) + 1.0)
				surv += math.Exp(lgN1 - lgJ1 - lgNJ1 + float64(j)*logQ + float64(n-j)*logP)
			}
		} else {
			var fail float64
			for j := 0; j < k; j++ {
				lgJ1, _ := math.Lgamma(float64(j) + 1.0)
				lgNJ1, _ := math.Lgamma(float64(n-j) + 1.0)
				fail += math.Exp(lgN1 - lgJ1 - lgNJ1 + float64(j)*logQ + float64(n-j)*logP)
			}
			surv = 1.0 - fail
		}
		if surv >= conf {
			return p
		}
	}
	return maxP
}

// kcpFrameHasPush reports whether a raw KCP payload frame contains at least one PUSH segment.
func kcpFrameHasPush(frame []byte) bool {
	for len(frame) >= IKCP_OVERHEAD {
		cmd := frame[4]
		if cmd == IKCP_CMD_PUSH {
			return true
		}
		length := int(binary.LittleEndian.Uint32(frame[20:24]))
		if length < 0 || IKCP_OVERHEAD+length > len(frame) {
			return false
		}
		frame = frame[IKCP_OVERHEAD+length:]
	}
	return false
}

// parseFECFlag extracts the base FEC packet type (typeData/typeParity/typeTailParity/typeOOB)
// and dynamic tier ID (encoded in the high byte of the 16-bit FEC flag).
// Tier 0 uses exact legacy wire markers 0x00f1/0x00f2/0x00f3.
func parseFECFlag(raw uint16) (baseType uint16, tier uint8, ok bool) {
	b := raw & 0x00ff
	t := uint8(raw >> 8)
	if b == typeOOB && t == 0 {
		return typeOOB, 0, true
	}
	if b == typeData && t == fecTierBypass {
		return typeData, fecTierBypass, true
	}
	if (b == typeData || b == typeParity || b == typeTailParity || b == typeHARQParity || b == typeHARQTailParity) && t <= maxDynamicFECTier && t != fecTierBypass {
		return b, t, true
	}
	return 0, 0, false
}

type fecSlot struct {
	active  bool
	shardId uint32
	group   *shardGroup
}

// fecPacket is a decoded FEC packet
type fecPacket []byte

func (bts fecPacket) seqid() uint32 { return binary.LittleEndian.Uint32(bts) }
func (bts fecPacket) flag() uint16  { return binary.LittleEndian.Uint16(bts[4:]) & 0x00ff }
func (bts fecPacket) tier() uint8   { return uint8(binary.LittleEndian.Uint16(bts[4:]) >> 8) }
func (bts fecPacket) data() []byte {
	f := bts.flag()
	if f == typeTailParity || f == typeHARQTailParity {
		return bts[fecHeaderSize+1:]
	}
	return bts[fecHeaderSize:]
}

// shardGroup holds the deduplicated FEC shards belonging to one shard set.
// Ordering is unnecessary because shards are placed into decodeCache slots by
// seqid % shardSize once enough shards arrive.
type shardGroup struct {
	elements []fecPacket
	// A group spans at most 256 consecutive sequence IDs, so their low
	// 8 bits uniquely identify its shards.
	marks         [32]byte
	tailData      int
	tailDone      bool
	lastPktMs     uint32
	harqRequested uint8
	harqLastMs    uint32
}

func newShardGroup() *shardGroup {
	return &shardGroup{}
}

func (g *shardGroup) Len() int { return len(g.elements) }

func (g *shardGroup) Push(pkt fecPacket) {
	g.elements = append(g.elements, pkt)
	sn := pkt.seqid()
	// Bits 3-7 select the byte; bits 0-2 select the bit to set.
	g.marks[(sn>>3)&31] |= byte(1) << (sn & 7)
}

func (g *shardGroup) Pop() fecPacket {
	n := len(g.elements)
	x := g.elements[n-1]
	g.elements[n-1] = nil // clear to avoid memory leak
	g.elements = g.elements[:n-1]
	sn := x.seqid()
	// Clear the bit corresponding to the removed shard.
	g.marks[(sn>>3)&31] &^= byte(1) << (sn & 7)
	return x
}

func (g *shardGroup) Has(sn uint32) bool {
	// A set bit indicates that this shard is present.
	return g.marks[(sn>>3)&31]&(byte(1)<<(sn&7)) != 0
}

func (g *shardGroup) clear() {
	for g.Len() > 0 {
		defaultBufferPool.Put(g.Pop())
	}
}

// fecDecoder decodes incoming packets.
// It collects shards grouped by shard ID and attempts Reed-Solomon recovery
// when enough shards have been received.
type fecDecoder struct {
	dataShards   int
	parityShards int
	shardSize    int
	slots        [fecRingSlots]fecSlot
	activeCount  int
	paws         uint32 // Protect Against Wrapped Sequence numbers

	// newestShardId tracks the newest shard set observed; sufficiently older
	// sets are discarded.
	newestShardId uint32
	hasNewest     bool

	// caches
	decodeCache [][]byte
	flagCache   []bool
	freeShards  []*shardGroup // cleared groups available for reuse
	zeroBuf     [maxPacketSize]byte

	// RS decoder
	codec reedsolomon.Encoder

	// auto-tuning: dynamically adjusts dataShards/parityShards ratio
	// by detecting the period of data vs parity pulses in the incoming stream
	autoTune   autoTune
	shouldTune bool // true when a type mismatch is detected, triggering auto-tune
	fixedTier  bool // true for explicit dynamic FEC tiers (exact geometry, no period guessing)
}

func (dec *fecDecoder) lookupShard(shardId uint32) (*shardGroup, bool) {
	slot := &dec.slots[shardId&fecRingMask]
	if slot.active && slot.shardId == shardId {
		return slot.group, true
	}
	return nil, false
}

func (dec *fecDecoder) activeShardSets() int {
	return dec.activeCount
}

func (dec *fecDecoder) clearAllSlots() {
	for i := range dec.slots {
		if dec.slots[i].active {
			dec.recycleShard(dec.slots[i].group)
			dec.slots[i] = fecSlot{}
		}
	}
	dec.activeCount = 0
}

func newRSCodec(dataShards, parityShards int) (reedsolomon.Encoder, error) {
	if dataShards+parityShards > 16 {
		return reedsolomon.New(dataShards, parityShards, reedsolomon.WithInversionCache(false))
	}
	return reedsolomon.New(dataShards, parityShards)
}

func newFECDecoder(dataShards, parityShards int) *fecDecoder {
	if dataShards <= 0 || parityShards <= 0 {
		return nil
	}

	if dataShards+parityShards > 256 {
		return nil
	}

	dec := new(fecDecoder)
	dec.dataShards = dataShards
	dec.parityShards = parityShards
	dec.shardSize = dataShards + parityShards
	dec.paws = 0xffffffff / uint32(dec.shardSize) * uint32(dec.shardSize)
	codec, err := newRSCodec(dataShards, parityShards)
	if err != nil {
		return nil
	}
	dec.codec = codec
	dec.decodeCache = make([][]byte, dec.shardSize)
	dec.flagCache = make([]bool, dec.shardSize)
	dec.freeShards = make([]*shardGroup, 0, maxShardSets+1)
	return dec
}

func newFECDecoderFixed(dataShards, parityShards int) *fecDecoder {
	dec := newFECDecoder(dataShards, parityShards)
	if dec != nil {
		dec.fixedTier = true
	}
	return dec
}

// decode a fec packet
func (dec *fecDecoder) decode(in fecPacket) [][]byte {
	// guard against packets exceeding the buffer pool capacity
	if len(in) > maxPacketSize {
		return nil
	}

	// Reject sequence IDs at or beyond paws.
	if in.seqid() >= dec.paws {
		return nil
	}

	isTailPkt := in.flag() == typeTailParity || in.flag() == typeHARQTailParity
	isParityPkt := in.flag() == typeParity || in.flag() == typeHARQParity
	if isTailPkt {
		if len(in) <= fecHeaderSize+1 || in.seqid()%uint32(dec.shardSize) < uint32(dec.dataShards) {
			return nil
		}
	}

	if !dec.fixedTier {
		// Sample the packet type for auto-tuning (skip tail/HARQ parity so it never confuses period detection).
		if !isTailPkt && in.flag() != typeHARQParity {
			if in.flag() == typeData {
				dec.autoTune.Sample(true, in.seqid())
			} else {
				dec.autoTune.Sample(false, in.seqid())
			}
		}

		// check if the packet type matches the current FEC parameters
		if in.seqid()%uint32(dec.shardSize) < uint32(dec.dataShards) {
			if in.flag() != typeData { // expect typeData
				dec.shouldTune = true
			}
		} else {
			if !isParityPkt && !isTailPkt {
				dec.shouldTune = true
			}
		}

		// perform auto-tuning if the decoder detects packet type mismatches.
		// This means the peer has changed FEC parameters and we must adapt.
		if dec.shouldTune {
			autoDS := dec.autoTune.FindPeriod(true)  // detect data shard period
			autoPS := dec.autoTune.FindPeriod(false) // detect parity shard period

			// validate the auto-tuned parameters
			if autoDS > 0 && autoPS > 0 && autoDS+autoPS <= 256 {
				if autoDS != dec.dataShards || autoPS != dec.parityShards {
					// apply the new FEC parameters
					dec.dataShards = autoDS
					dec.parityShards = autoPS
					dec.shardSize = autoDS + autoPS
					// recycle old shards before resetting slots
					dec.clearAllSlots()
					codec, err := newRSCodec(autoDS, autoPS)
					if err != nil {
						return nil
					}
					dec.codec = codec
					dec.decodeCache = make([][]byte, dec.shardSize)
					dec.flagCache = make([]bool, dec.shardSize)
					dec.paws = 0xffffffff / uint32(dec.shardSize) * uint32(dec.shardSize)
					dec.newestShardId = in.seqid() / uint32(dec.shardSize)
					dec.hasNewest = true
					DefaultSnmp.storeFECShardMin(dec.newestShardId)
				}
				// reset shouldTune flag regardless of whether parameters changed
				// to avoid permanent blocking when detected parameters match current ones
				dec.shouldTune = false
			}
			return nil
		}
	} else {
		// Fixed-tier geometry: strictly validate shard index vs type.
		if in.seqid()%uint32(dec.shardSize) < uint32(dec.dataShards) {
			if in.flag() != typeData {
				return nil
			}
		} else if !isParityPkt && !isTailPkt {
			return nil
		}
	}

	// get the shard group for this shard id via O(1) fixed ring slot
	shardId := dec.getShardId(in.seqid())
	if dec.hasNewest && _itimediff(dec.newestShardId*uint32(dec.shardSize), shardId*uint32(dec.shardSize)) > maxShardSets*int32(dec.shardSize) {
		return nil
	}

	slot := &dec.slots[shardId&fecRingMask]
	var shard *shardGroup
	if slot.active && slot.shardId == shardId {
		shard = slot.group
	} else {
		if slot.active {
			if _itimediff(shardId*uint32(dec.shardSize), slot.shardId*uint32(dec.shardSize)) <= 0 {
				return nil
			}
			dec.recycleShard(slot.group)
			slot.active = false
			slot.group = nil
			dec.activeCount--
		}
		// Reuse a cleared group and its backing slice before allocating a new one.
		if n := len(dec.freeShards); n > 0 {
			shard = dec.freeShards[n-1]
			dec.freeShards[n-1] = nil
			dec.freeShards = dec.freeShards[:n-1]
		} else {
			shard = newShardGroup()
			// A group is processed as soon as it holds dataShards packets.
			shard.elements = make([]fecPacket, 0, dec.dataShards)
		}
		slot.active = true
		slot.shardId = shardId
		slot.group = shard
		dec.activeCount++
		DefaultSnmp.increaseFECShardSet()
	}

	// ignore completed tail groups or duplicate packets
	if shard.tailDone || shard.Has(in.seqid()) {
		return nil
	}

	if isTailPkt {
		m := int(in[fecHeaderSize])
		if m < 1 || m >= dec.dataShards {
			return nil
		}
		if shard.tailData == 0 {
			shard.tailData = m
		} else if shard.tailData != m {
			return nil
		}
	}

	// update statistics for parity shards
	if isParityPkt || isTailPkt {
		DefaultSnmp.increaseFECParityShards()
	}

	// push the packet into the shard group
	pkt := fecPacket(defaultBufferPool.Get()[:len(in)])
	copy(pkt, in)
	shard.Push(pkt)
	shard.lastPktMs = currentMs()

	// update the newest shard id and sweep expired slots only when newest advances
	if !dec.hasNewest || _itimediff(shardId*uint32(dec.shardSize), dec.newestShardId*uint32(dec.shardSize)) > 0 {
		dec.newestShardId = shardId
		dec.hasNewest = true
		DefaultSnmp.storeFECShardMin(dec.newestShardId)
		dec.discardShards()
	}

	// try to recover data if we have enough shards
	needShards := dec.dataShards
	isTail := shard.tailData > 0
	if isTail {
		needShards = shard.tailData
	}
	if shard.Len() < needShards {
		return nil
	}

	var numDataShard, maxlen int

	// prepare the decode cache
	shards := dec.decodeCache
	shardsflag := dec.flagCache
	for k := range dec.decodeCache {
		shards[k] = nil
		shardsflag[k] = false
	}

	for _, pkt := range shard.elements {
		seqid := pkt.seqid()
		idx := int(seqid % uint32(dec.shardSize))
		pdata := pkt.data()
		shards[idx] = pdata
		shardsflag[idx] = true
		if pkt.flag() == typeData && idx < needShards {
			numDataShard++
		}
		if len(pdata) > maxlen {
			maxlen = len(pdata)
		}
	}
	// case 1: all required data shards are present
	if numDataShard == needShards {
		DefaultSnmp.increaseFECFullShardSet()
		clear(shards)
		shard.clear()
		if isTail {
			shard.tailDone = true
		}
		return nil
	}

	// case 2: some data shards are missing, try to recover
	// fill '0' into the tail of each shard to make them equal-sized
	recovered := make([][]byte, 0, needShards-numDataShard)
	for k := range shards {
		if shards[k] != nil {
			dlen := len(shards[k])
			shards[k] = shards[k][:maxlen]
			clear(shards[k][dlen:])
			continue
		}

		if k < needShards {
			// prepare memory for the data recovery
			shards[k] = defaultBufferPool.Get()[:0]
			recovered = append(recovered, shards[k])
			continue
		}
		if k < dec.dataShards {
			// virtual zero-padded data shard for shortened-RS tail decoding
			shards[k] = dec.zeroBuf[:maxlen]
		}
	}

	// Reed-Solomon Erasure Code Decoding
	err := dec.codec.ReconstructData(shards)
	if err != nil {
		// recovery failed, record the error
		DefaultSnmp.increaseFECErrs()
		// recycle new buffers if failed
		// NOTE: if success, these buffers are returned in 'recovered' and will be recycled by the caller
		defaultBufferPool.Puts(recovered)
		clear(shards)
		shard.clear()
		if isTail {
			shard.tailDone = true
		}
		return nil
	}

	n := 0
	for k := range shards[:needShards] {
		if !shardsflag[k] {
			recovered[n] = shards[k]
			n++
		}
	}

	// record the number of recovered packets
	DefaultSnmp.addFECRecovered(len(recovered))
	clear(shards)
	shard.clear()
	if isTail {
		shard.tailDone = true
	}
	return recovered
}

func (dec *fecDecoder) recycleShard(shard *shardGroup) {
	shard.clear()
	shard.tailData = 0
	shard.tailDone = false
	shard.lastPktMs = 0
	shard.harqRequested = 0
	shard.harqLastMs = 0
	// Keep only a bounded number of empty groups for subsequent shard sets.
	if len(dec.freeShards) < cap(dec.freeShards) {
		dec.freeShards = append(dec.freeShards, shard)
	}
}

// collectHARQNacks inspects active incomplete shard groups and emits NACK requests
// for groups that were either passed by a newer group or stayed idle >= harqTailWaitMs.
func (dec *fecDecoder) collectHARQNacks(tier uint8, nowMs uint32, srttMs uint32, includeNewest bool, out []harqNackReq) []harqNackReq {
	if dec == nil || dec.activeCount == 0 || !dec.hasNewest {
		return out
	}
	cooldown := int32(srttMs)
	if cooldown < harqMinCooldown {
		cooldown = harqMinCooldown
	}
	for i := range dec.slots {
		slot := &dec.slots[i]
		if !slot.active || slot.group == nil {
			continue
		}
		g := slot.group
		if g.tailDone || g.harqRequested >= harqMaxRounds {
			continue
		}
		needShards := dec.dataShards
		if g.tailData > 0 {
			needShards = g.tailData
		}
		curLen := g.Len()
		if curLen == 0 || curLen >= needShards {
			continue
		}
		passed := _itimediff(dec.newestShardId*uint32(dec.shardSize), slot.shardId*uint32(dec.shardSize)) > 0
		if !passed {
			if !includeNewest {
				continue
			}
			// On the newest (unpassed) group, only trigger tail NACK when the group is
			// explicitly tail-sealed or mostly received, so a lone ACK/request packet
			// never wastes NACK bandwidth or exhausts harqMaxRounds prematurely.
			minPartial := (needShards * 2) / 3
			if minPartial < 3 {
				minPartial = 3
			}
			if (g.tailData == 0 && curLen < minPartial) || _itimediff(nowMs, g.lastPktMs) < harqTailWaitMs {
				continue
			}
		}
		if g.harqRequested > 0 && _itimediff(nowMs, g.harqLastMs) < cooldown {
			continue
		}
		missing := needShards - curLen
		if missing > harqMaxPerNack {
			missing = harqMaxPerNack
		}
		g.harqRequested++
		g.harqLastMs = nowMs
		out = append(out, harqNackReq{
			tier:    tier,
			shardID: slot.shardId,
			missing: uint16(missing),
		})
	}
	return out
}

// getShardId calculates the shard id based on the sequence id
func (dec *fecDecoder) getShardId(seqid uint32) uint32 {
	return seqid / uint32(dec.shardSize)
}

// discardShards removes shards that are too old from the fixed ring slots.
func (dec *fecDecoder) discardShards() {
	newestSeq := dec.newestShardId * uint32(dec.shardSize)
	threshold := maxShardSets * int32(dec.shardSize)
	for i := range dec.slots {
		if !dec.slots[i].active {
			continue
		}
		if _itimediff(newestSeq, dec.slots[i].shardId*uint32(dec.shardSize)) > threshold {
			dec.recycleShard(dec.slots[i].group)
			dec.slots[i] = fecSlot{}
			dec.activeCount--
		}
	}
	DefaultSnmp.storeFECShardSet(dec.activeCount)
}

type (
	// fecEncoder for encoding outgoing packets
	fecEncoder struct {
		baseDataShards   int
		baseParityShards int
		dataShards       int
		parityShards     int
		shardSize        int
		paws             uint32 // Protect Against Wrapped Sequence numbers
		next             uint32 // next seqid for activeTier

		// Dynamic multi-tier FEC state:
		//   0 = base (dataShards/parityShards), 1 = 20/8 (40%), 2 = 20/12 (60%)
		// Tier switches happen cleanly at group boundaries (shardCount == 0), and
		// each tier keeps its own monotonic seqid space so out-of-order cross-tier
		// packets decode independently at the receiver with zero loss or stall.
		activeTier  uint8
		desiredTier atomic.Uint32
		tierNext    [maxDynamicFECTier + 1]uint32
		tierCodecs  [maxDynamicFECTier + 1]reedsolomon.Encoder

		shardCount int // number of data shards collected
		maxSize    int // maximum data shard length

		headerOffset  int // FEC header offset
		payloadOffset int // FEC payload offset

		// Adaptive parity skip: when activeFECPct == 0, skip Reed-Solomon encoding
		// at group boundaries while advancing seqid cleanly so decoder stays synced.
		// When bypassMarker is enabled (dynamic-FEC peers), 0% data packets are tagged
		// with 0x03f1 so the receiver also bypasses fecDecoder (zero-copy RX).
		paritySkip       atomic.Bool
		bypassMarker     atomic.Bool
		tailFlushEnabled atomic.Bool
		tailLossPermille atomic.Uint32
		harqEnabled      atomic.Bool
		harqSentParity   atomic.Int32
		harq             atomic.Pointer[harqCache]
		idleResetMs      atomic.Int64
		lastGroupMs   uint32
		hasLastGroup  bool
		skippingGroup bool

		// caches
		shardCache     [][]byte
		encodeCache    [][]byte
		tsLatestPacket int64

		// RS encoder for activeTier
		codec reedsolomon.Encoder
	}
)

func (enc *fecEncoder) SetParitySkip(skip bool) {
	enc.paritySkip.Store(skip)
}

// SetBypassMarker enables explicit 0x03f1 tagging when paritySkip is active
// (only enable after confirming peer supports dynamic FEC).
func (enc *fecEncoder) SetBypassMarker(enable bool) {
	enc.bypassMarker.Store(enable)
}

func (enc *fecEncoder) SetIdleReset(d time.Duration) {
	enc.idleResetMs.Store(d.Milliseconds())
}

// SetTailFlush enables 2ms silent tail-closing shortened-RS parity emission and
// bypass tagging (0x03f1) for pure ACK/control packets.
func (enc *fecEncoder) SetTailFlush(enable bool) {
	enc.tailFlushEnabled.Store(enable)
}

func (enc *fecEncoder) TailFlushEnabled() bool {
	return enc.tailFlushEnabled.Load()
}

// SetTailLossPermille updates the estimated physical packet loss (0..750 permille)
// used to size shortened-RS tail parity shards.
func (enc *fecEncoder) SetTailLossPermille(permille uint32) {
	if permille > 750 {
		permille = 750
	}
	enc.tailLossPermille.Store(permille)
}

// SetHARQEnabled turns on the bounded parity repair cache for Type-II RS-HARQ.
func (enc *fecEncoder) SetHARQEnabled(enable bool) {
	if enable && enc.harq.Load() == nil {
		enc.harq.CompareAndSwap(nil, new(harqCache))
	}
	enc.harqEnabled.Store(enable)
}

// SetHARQSentParityHint records how many leading parity shards (0..parityShards)
// are expected to be emitted on the wire so HARQ repairs prefer unsent shards first.
func (enc *fecEncoder) SetHARQSentParityHint(n int) {
	if n < 0 {
		n = 0
	}
	enc.harqSentParity.Store(int32(n))
}

func (enc *fecEncoder) harqTakeRepairs(tier uint8, shardID uint32, missing int) [][]byte {
	if !enc.harqEnabled.Load() {
		return nil
	}
	hc := enc.harq.Load()
	if hc == nil {
		return nil
	}
	return hc.takeRepairs(tier, shardID, missing, currentMs())
}

// HasPendingTail reports whether an open non-skipped shard group holds 1..dataShards-1 packets.
func (enc *fecEncoder) HasPendingTail() bool {
	return enc.shardCount > 0 && !enc.skippingGroup
}

// SetTier requests a dynamic FEC tier transition (0=base, 1=20/8, 2=20/12, 4=40/10, 5=40/18, 6=40/28, 7=40/38).
// Applied cleanly on the next shard-group boundary (shardCount == 0).
func (enc *fecEncoder) SetTier(tier uint8) {
	if tier > maxDynamicFECTier || tier == fecTierBypass {
		return
	}
	enc.desiredTier.Store(uint32(tier))
}

func (enc *fecEncoder) ActiveTier() uint8 {
	return uint8(enc.desiredTier.Load())
}

func (enc *fecEncoder) switchTierAtBoundary(want uint8) {
	if want == enc.activeTier || want > maxDynamicFECTier || want == fecTierBypass {
		return
	}
	ds, ps := enc.baseDataShards, enc.baseParityShards
	if want > 0 {
		var ok bool
		ds, ps, ok = DynamicFECTierShards(want)
		if !ok {
			return
		}
	}
	codec := enc.tierCodecs[want]
	if codec == nil {
		var err error
		codec, err = newRSCodec(ds, ps)
		if err != nil {
			return
		}
		enc.tierCodecs[want] = codec
	}
	need := ds + ps
	if len(enc.shardCache) < need {
		old := len(enc.shardCache)
		grown := make([][]byte, need)
		copy(grown, enc.shardCache)
		for k := old; k < need; k++ {
			grown[k] = make([]byte, maxPacketSize)
		}
		enc.shardCache = grown
		enc.encodeCache = make([][]byte, need)
	}
	enc.tierNext[enc.activeTier] = enc.next
	enc.activeTier = want
	enc.dataShards = ds
	enc.parityShards = ps
	enc.shardSize = need
	enc.paws = 0xffffffff / uint32(need) * uint32(need)
	enc.codec = codec
	enc.next = enc.tierNext[want]
}

func newFECEncoder(dataShards, parityShards, offset int) *fecEncoder {
	if dataShards <= 0 || parityShards <= 0 {
		return nil
	}
	enc := new(fecEncoder)
	enc.baseDataShards = dataShards
	enc.baseParityShards = parityShards
	enc.dataShards = dataShards
	enc.parityShards = parityShards
	enc.shardSize = dataShards + parityShards
	enc.paws = 0xffffffff / uint32(enc.shardSize) * uint32(enc.shardSize)
	enc.headerOffset = offset
	enc.payloadOffset = enc.headerOffset + fecHeaderSize

	codec, err := newRSCodec(dataShards, parityShards)
	if err != nil {
		return nil
	}
	enc.codec = codec
	enc.tierCodecs[0] = codec

	// caches
	enc.encodeCache = make([][]byte, enc.shardSize)
	enc.shardCache = make([][]byte, enc.shardSize)
	for k := range enc.shardCache {
		enc.shardCache[k] = make([]byte, maxPacketSize)
	}
	return enc
}

// encode encodes a packet and may output parity shards once enough data shards
// have been collected. The contents of ps are overwritten on subsequent calls.
func (enc *fecEncoder) encode(b []byte, rto uint32) [][]byte {
	// Pure ACK/WASK/WINS frames bypass RS encoding when tail-flush + bypassMarker
	// are negotiated so control packets never pollute data shard groups or trigger tail flushes.
	if enc.tailFlushEnabled.Load() && enc.bypassMarker.Load() &&
		len(b) >= enc.payloadOffset+2+IKCP_OVERHEAD && !kcpFrameHasPush(b[enc.payloadOffset+2:]) {
		enc.sealBypassData(b[enc.headerOffset:])
		binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
		return nil
	}

	// At shard group boundary, apply any requested dynamic tier switch and decide
	// whether to skip Reed-Solomon encoding for this group.
	if enc.shardCount == 0 {
		if want := uint8(enc.desiredTier.Load()); want != enc.activeTier {
			enc.switchTierAtBoundary(want)
		}
		skip := enc.paritySkip.Load()
		curMs := currentMs()
		if skip {
			if idleMs := enc.idleResetMs.Load(); idleMs > 0 && enc.hasLastGroup && int64(_itimediff(curMs, enc.lastGroupMs)) >= idleMs {
				skip = false
				enc.paritySkip.Store(false)
			}
		}
		enc.lastGroupMs = curMs
		enc.hasLastGroup = true
		enc.skippingGroup = skip
	}

	// The header format:
	// | FEC SEQID(4B) | FEC TYPE(2B) | SIZE (2B) | PAYLOAD(SIZE-2) |
	// |<-headerOffset                |<-payloadOffset
	if enc.skippingGroup {
		if enc.bypassMarker.Load() {
			enc.sealBypassData(b[enc.headerOffset:])
			binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
			return nil
		}
		enc.sealData(b[enc.headerOffset:])
		binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
		enc.shardCount++
		if enc.shardCount == enc.dataShards {
			enc.shardCount = 0
			enc.skipParity()
		}
		return nil
	}

	enc.sealData(b[enc.headerOffset:])
	binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))

	// copy data from payloadOffset to fec shard cache
	sz := len(b)
	enc.shardCache[enc.shardCount] = enc.shardCache[enc.shardCount][:sz]
	copy(enc.shardCache[enc.shardCount][enc.payloadOffset:], b[enc.payloadOffset:])
	enc.shardCount++

	// Track the maximum data shard length.
	if sz > enc.maxSize {
		enc.maxSize = sz
	}

	// Generate Reed-Solomon erasure codes once enough data shards are collected.
	now := int64(currentMs())
	// record the time of the latest data packet
	tsLastPacket := atomic.SwapInt64(&enc.tsLatestPacket, now)

	if enc.shardCount != enc.dataShards {
		return nil
	}

	maxSize := enc.maxSize
	// reset shard count and max size
	enc.shardCount = 0
	enc.maxSize = 0

	// Generate parity shards once enough data shards are collected.
	// Whether to generate parity depends on the interval between the
	// latest two data packets.
	//
	// If the interval is at least rto, treat the data as non-contiguous and
	// skip parity generation to avoid unhelpful parity packets.
	//
	// Even when parity generation is skipped, advance seqid to preserve
	// sequence-number progression.
	// This is important for the receiver to detect lost packets.
	// See fecEncoder.skipParity(). The RTO is in milliseconds; see
	// (*UDPSession).rto().
	//
	if now-tsLastPacket >= int64(rto) {
		// Non-continuous data detected, skip this parity generation.
		// Though no parity shard is sent for non-contiguous data, seqid
		// must still advance.
		enc.skipParity()
		return nil
	}

	// Clear the tail of each data shard to make them equal in size.
	for i := 0; i < enc.dataShards; i++ {
		shard := enc.shardCache[i]
		slen := len(shard)
		clear(shard[slen:maxSize])
	}

	// construct equal-sized slice with stripped header
	cache := enc.encodeCache[:enc.shardSize]
	for k := range cache {
		cache[k] = enc.shardCache[k][enc.payloadOffset:maxSize]
	}

	// Reed-Solomon Erasure Code Encoding
	err := enc.codec.Encode(cache)
	if err != nil {
		// encoding failed, record the error but keep the seqid monotonic increasing
		DefaultSnmp.increaseFECErrs()
		enc.skipParity()
		return nil
	}

	ps := enc.shardCache[enc.dataShards:enc.shardSize]
	var groupID uint32
	if len(ps) > 0 {
		groupID = enc.next / uint32(enc.shardSize)
	}
	for k := range ps {
		enc.sealParity(ps[k][enc.headerOffset:]) // NOTE(x): seal parity will increase the seqid by 1
		ps[k] = ps[k][:maxSize]
	}
	if enc.harqEnabled.Load() && len(ps) > 0 {
		if hc := enc.harq.Load(); hc != nil {
			hc.saveGroup(enc.activeTier, groupID, false, enc.headerOffset, ps, int(enc.harqSentParity.Load()), currentMs())
		}
	}
	return ps
}

// sealData and sealParity write the sequence number and type (with tier in high byte) into the FEC header.
func (enc *fecEncoder) sealData(data []byte) {
	binary.LittleEndian.PutUint32(data, enc.next)
	binary.LittleEndian.PutUint16(data[4:], uint16(enc.activeTier)<<8|typeData)
	enc.next = (enc.next + 1) % enc.paws
}

// sealBypassData tags a 0% FEC data packet with 0x03f1 without advancing Tier 0's seqid.
func (enc *fecEncoder) sealBypassData(data []byte) {
	binary.LittleEndian.PutUint32(data, 0)
	binary.LittleEndian.PutUint16(data[4:], uint16(fecTierBypass)<<8|typeData)
}

// flushTail seals an open partial shard group (1 <= shardCount < dataShards)
// by zero-padding virtual data shards and emitting only enough shortened-RS
// tail parity shards (typeTailParity 0xf4 with actualData=m at payloadOffset)
// to meet target confidence (98% normal, 99.9% for small <=3 packet tails).
func (enc *fecEncoder) flushTail(maxOutSize int) [][]byte {
	if enc.shardCount <= 0 || enc.shardCount >= enc.dataShards || enc.skippingGroup {
		return nil
	}
	m := enc.shardCount
	maxSize := enc.maxSize
	loss := float64(enc.tailLossPermille.Load()) / 1000.0
	conf := 0.98
	if m <= 3 {
		conf = 0.999
	}
	nParity := MinFECParityForConfidence(m, loss, conf, enc.parityShards)
	enc.shardCount = 0
	enc.maxSize = 0

	if nParity <= 0 || maxSize <= enc.payloadOffset || maxSize+1 > maxOutSize {
		enc.next = (enc.next + uint32(enc.shardSize-m)) % enc.paws
		return nil
	}

	for i := 0; i < m; i++ {
		shard := enc.shardCache[i]
		slen := len(shard)
		shard = shard[:maxSize]
		clear(shard[slen:maxSize])
		enc.shardCache[i] = shard
	}
	for i := m; i < enc.dataShards; i++ {
		shard := enc.shardCache[i][:maxSize]
		clear(shard[enc.payloadOffset:maxSize])
		enc.shardCache[i] = shard
	}

	cache := enc.encodeCache[:enc.shardSize]
	for k := range cache {
		cache[k] = enc.shardCache[k][enc.payloadOffset:maxSize]
	}
	if err := enc.codec.Encode(cache); err != nil {
		DefaultSnmp.increaseFECErrs()
		enc.next = (enc.next + uint32(enc.shardSize-m)) % enc.paws
		return nil
	}

	// Advance seqid over unused virtual data shards to the parity start index.
	enc.next = (enc.next + uint32(enc.dataShards-m)) % enc.paws
	groupID := enc.next / uint32(enc.shardSize)

	ps := enc.shardCache[enc.dataShards:enc.shardSize]
	for k := 0; k < nParity; k++ {
		p := ps[k][:maxSize+1]
		copy(p[enc.payloadOffset+1:maxSize+1], p[enc.payloadOffset:maxSize])
		p[enc.payloadOffset] = byte(m)
		enc.sealTailParity(p[enc.headerOffset:])
		ps[k] = p
	}
	if rem := enc.parityShards - nParity; rem > 0 {
		enc.next = (enc.next + uint32(rem)) % enc.paws
	}
	if enc.harqEnabled.Load() && nParity > 0 {
		if hc := enc.harq.Load(); hc != nil {
			hc.saveGroup(enc.activeTier, groupID, true, enc.headerOffset, ps[:nParity], 0, currentMs())
		}
	}
	return ps[:nParity]
}

func (enc *fecEncoder) sealParity(data []byte) {
	binary.LittleEndian.PutUint32(data, enc.next)
	binary.LittleEndian.PutUint16(data[4:], uint16(enc.activeTier)<<8|typeParity)
	enc.next = (enc.next + 1) % enc.paws
}

func (enc *fecEncoder) sealTailParity(data []byte) {
	binary.LittleEndian.PutUint32(data, enc.next)
	binary.LittleEndian.PutUint16(data[4:], uint16(enc.activeTier)<<8|typeTailParity)
	enc.next = (enc.next + 1) % enc.paws
}

// encodeOOB encodes an out-of-band packet
func (enc *fecEncoder) encodeOOB(b []byte) {
	enc.sealOOB(b[enc.headerOffset:])
	binary.LittleEndian.PutUint16(b[enc.payloadOffset:], uint16(len(b[enc.payloadOffset:])))
}

// sealOOB seals an out-of-band packet
func (enc *fecEncoder) sealOOB(data []byte) {
	binary.LittleEndian.PutUint32(data, uint32(0xffffffff)) // use max uint32 as OOB seqid
	binary.LittleEndian.PutUint16(data[4:], typeOOB)
}

// skipParity skips the whole parity block by advancing the seqid
func (enc *fecEncoder) skipParity() {
	enc.next = (enc.next + uint32(enc.parityShards)) % enc.paws
}
