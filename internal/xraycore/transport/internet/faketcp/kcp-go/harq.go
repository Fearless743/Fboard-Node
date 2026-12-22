package kcp

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

const (
	harqNackMagic0   = 'H'
	harqNackMagic1   = 'Q'
	harqNackVersion  = 1
	HARQNackOOBLen   = 10 // [magic0][magic1][ver][tier][shardID:4B BE][missing:2B BE]
	harqMaxGroups    = 32
	harqMaxBytes     = 2 * 1024 * 1024 // 2 MiB bounded cache per session
	harqMaxAgeMs     = 1500
	harqMaxPerNack   = 4 // cap repair burst per NACK to avoid amplification
	harqMaxRounds    = 3 // max NACK rounds per group before leaving recovery to KCP ARQ
	harqTailWaitMs   = 12
	harqMinCooldown  = 30
)

type harqNackReq struct {
	tier    uint8
	shardID uint32
	missing uint16
}

// EncodeHARQNackOOB encodes a 10-byte unreliable OOB NACK requesting `missing`
// additional RS parity shards for (tier, shardID).
func EncodeHARQNackOOB(tier uint8, shardID uint32, missing uint16) [HARQNackOOBLen]byte {
	var buf [HARQNackOOBLen]byte
	buf[0] = harqNackMagic0
	buf[1] = harqNackMagic1
	buf[2] = harqNackVersion
	buf[3] = tier
	binary.BigEndian.PutUint32(buf[4:8], shardID)
	binary.BigEndian.PutUint16(buf[8:10], missing)
	return buf
}

// DecodeHARQNackOOB parses a 10-byte HARQ OOB NACK payload.
func DecodeHARQNackOOB(data []byte) (tier uint8, shardID uint32, missing uint16, ok bool) {
	if len(data) != HARQNackOOBLen || data[0] != harqNackMagic0 || data[1] != harqNackMagic1 || data[2] != harqNackVersion {
		return 0, 0, 0, false
	}
	tier = data[3]
	if tier > maxDynamicFECTier || tier == fecTierBypass {
		return 0, 0, 0, false
	}
	missing = binary.BigEndian.Uint16(data[8:10])
	if missing == 0 {
		return 0, 0, 0, false
	}
	return tier, binary.BigEndian.Uint32(data[4:8]), missing, true
}

type harqGroupEntry struct {
	valid      bool
	tier       uint8
	shardID    uint32
	isTail     bool
	headerOff  int
	parity     [][]byte
	nextRepair int
	exhausted  bool // true once every unique parity shard in this group has been sent/repaired
	totalBytes int
	savedAtMs  uint32
}

// harqCache is a bounded FIFO/ring cache of recently encoded RS parity shards
// owned by a single fecEncoder. Guarded by its own mutex because sendWorker
// calls saveGroup outside UDPSession.mutex while HandleHARQNack calls takeRepairs.
type harqCache struct {
	mu         sync.Mutex
	entries    [harqMaxGroups]harqGroupEntry
	head       int // next write slot
	totalBytes int

	// Observability counters (safe to read via UDPSession.HARQStats).
	savedGroups   atomic.Uint64
	repairedPkts  atomic.Uint64
	nacksSent     atomic.Uint64
	nacksReceived atomic.Uint64
}

func (hc *harqCache) clearEntry(idx int) {
	e := &hc.entries[idx]
	if !e.valid {
		return
	}
	hc.totalBytes -= e.totalBytes
	if hc.totalBytes < 0 {
		hc.totalBytes = 0
	}
	for i := range e.parity {
		e.parity[i] = nil
	}
	*e = harqGroupEntry{}
}

func (hc *harqCache) evictOldest(needBytes int) {
	for i := 0; i < harqMaxGroups && hc.totalBytes+needBytes > harqMaxBytes; i++ {
		idx := (hc.head + i) % harqMaxGroups
		if hc.entries[idx].valid {
			hc.clearEntry(idx)
		}
	}
}

func (hc *harqCache) saveGroup(tier uint8, shardID uint32, isTail bool, headerOff int, ps [][]byte, initialSent int, nowMs uint32) {
	if len(ps) == 0 {
		return
	}
	groupBytes := 0
	for k := range ps {
		groupBytes += len(ps[k])
	}
	if groupBytes <= 0 || groupBytes > harqMaxBytes {
		return
	}
	copies := make([][]byte, len(ps))
	for k := range ps {
		c := make([]byte, len(ps[k]))
		copy(c, ps[k])
		copies[k] = c
	}
	nextIdx := initialSent
	exhausted := false
	if isTail {
		// Tail parity shards are all emitted immediately by flushTail; allow one
		// distinct repair pass only when the peer missed them.
		nextIdx = 0
	} else if nextIdx < 0 {
		nextIdx = 0
	} else if nextIdx >= len(copies) {
		exhausted = true
	}
	hc.mu.Lock()
	hc.clearEntry(hc.head)
	hc.evictOldest(groupBytes)
	hc.entries[hc.head] = harqGroupEntry{
		valid:      true,
		tier:       tier,
		shardID:    shardID,
		isTail:     isTail,
		headerOff:  headerOff,
		parity:     copies,
		nextRepair: nextIdx,
		exhausted:  exhausted,
		totalBytes: groupBytes,
		savedAtMs:  nowMs,
	}
	hc.head = (hc.head + 1) % harqMaxGroups
	hc.totalBytes += groupBytes
	hc.mu.Unlock()
	hc.savedGroups.Add(1)
}

func (hc *harqCache) takeRepairs(tier uint8, shardID uint32, want int, nowMs uint32) [][]byte {
	if want <= 0 {
		return nil
	}
	if want > harqMaxPerNack {
		want = harqMaxPerNack
	}
	hc.mu.Lock()
	defer hc.mu.Unlock()
	var e *harqGroupEntry
	for i := range hc.entries {
		cand := &hc.entries[i]
		if cand.valid && cand.tier == tier && cand.shardID == shardID {
			if _itimediff(nowMs, cand.savedAtMs) > harqMaxAgeMs {
				hc.clearEntry(i)
				return nil
			}
			e = cand
			break
		}
	}
	if e == nil || e.exhausted || len(e.parity) == 0 {
		return nil
	}
	rem := len(e.parity) - e.nextRepair
	if rem <= 0 {
		e.exhausted = true
		return nil
	}
	if want > rem {
		want = rem
	}
	out := make([][]byte, 0, want)
	for i := 0; i < want; i++ {
		idx := e.nextRepair
		e.nextRepair++
		src := e.parity[idx]
		if len(src) < e.headerOff+fecHeaderSize {
			continue
		}
		buf := defaultBufferPool.Get()[:len(src)]
		copy(buf, src)
		// Retag as HARQ repair parity so brutal pacing never prunes it and
		// regular FEC ratio estimation is unaffected.
		repairType := uint16(typeHARQParity)
		if e.isTail {
			repairType = uint16(typeHARQTailParity)
		}
		binary.LittleEndian.PutUint16(buf[e.headerOff+4:], uint16(e.tier)<<8|repairType)
		out = append(out, buf)
	}
	if e.nextRepair >= len(e.parity) {
		e.exhausted = true
	}
	if len(out) > 0 {
		hc.repairedPkts.Add(uint64(len(out)))
	}
	return out
}

// HARQStats reports per-session RS-HARQ counters for testing and observability.
type HARQStats struct {
	SavedGroups   uint64
	RepairedPkts  uint64
	NacksSent     uint64
	NacksReceived uint64
}
