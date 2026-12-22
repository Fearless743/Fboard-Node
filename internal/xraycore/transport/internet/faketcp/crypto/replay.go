package crypto

const (
	replayRingWords = 128 // 128 * 64 = 8192 bits (1 KiB); power-of-two for bitmask indexing
	replayRingMask  = replayRingWords - 1
	// ReplayWindowSize is the exact RFC 6479 non-aliasing sliding window capacity:
	// (replayRingWords - 1) * 64 = 8128 packets (~300ms reordering tolerance at 300 Mbps,
	// ~90ms at 1000 Mbps) while keeping Check/Accept O(1) with 0 allocations.
	ReplayWindowSize = (replayRingWords - 1) * 64
)

// ReplayWindow implements an RFC 6479 8128-packet sliding anti-replay window for
// monotonically increasing 64-bit packet counters starting from 1.
// Check is read-only so unauthenticated packets cannot poison window state.
type ReplayWindow struct {
	maxSeq uint64
	ring   [replayRingWords]uint64
}

func (w *ReplayWindow) Check(counter uint64) bool {
	if counter == 0 {
		return false
	}
	if w.maxSeq == 0 || counter > w.maxSeq {
		return true
	}
	if w.maxSeq-counter >= ReplayWindowSize {
		return false
	}
	word := (counter >> 6) & replayRingMask
	bit := counter & 63
	return (w.ring[word] & (uint64(1) << bit)) == 0
}

func (w *ReplayWindow) Accept(counter uint64) {
	if counter == 0 {
		return
	}
	if w.maxSeq == 0 {
		w.maxSeq = counter
		w.ring[(counter>>6)&replayRingMask] = uint64(1) << (counter & 63)
		return
	}
	if counter > w.maxSeq {
		oldBlock := w.maxSeq >> 6
		newBlock := counter >> 6
		if newBlock-oldBlock >= replayRingWords {
			w.ring = [replayRingWords]uint64{}
		} else {
			for b := oldBlock + 1; b <= newBlock; b++ {
				w.ring[b&replayRingMask] = 0
			}
		}
		w.maxSeq = counter
		w.ring[newBlock&replayRingMask] |= uint64(1) << (counter & 63)
		return
	}
	if w.maxSeq-counter >= ReplayWindowSize {
		return
	}
	w.ring[(counter>>6)&replayRingMask] |= uint64(1) << (counter & 63)
}
