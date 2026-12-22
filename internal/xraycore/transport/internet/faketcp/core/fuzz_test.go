package faketcp

import (
	"encoding/binary"
	"testing"
)

func FuzzFallbackIngest(f *testing.F) {
	// Seed: sequences of (seqOffset int16, flags byte, payloadLen byte, payload...)
	f.Add(uint32(1000), []byte{0, 0, 0, 4, 'G', 'E', 'T', ' ', 0, 4, 1, 2, '/', '\n'})
	f.Add(uint32(0xFFFFFFF8), []byte{0, 8, 0, 4, 'b', 'b', 'b', 'b', 0, 0, 0, 8, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a'})
	f.Add(uint32(500), []byte{0, 10, 1, 0})

	f.Fuzz(func(t *testing.T, initSeq uint32, script []byte) {
		fp := &fallbackPeer{
			rcvNxt: initSeq,
			ooo:    make(map[uint32][]byte, 4),
		}
		cur := script
		for len(cur) >= 4 {
			off := int16(binary.BigEndian.Uint16(cur[0:2]))
			hasFIN := (cur[2] & 1) != 0
			plen := int(cur[3])
			cur = cur[4:]
			if plen > len(cur) {
				plen = len(cur)
			}
			payload := cur[:plen]
			cur = cur[plen:]

			seq := initSeq + uint32(int32(off))
			_, _ = fp.ingestLocked(seq, payload, hasFIN)
			if len(fp.ooo) > maxFallbackOOO {
				t.Fatalf("ooo map exceeded cap: %d > %d", len(fp.ooo), maxFallbackOOO)
			}
		}
	})
}
