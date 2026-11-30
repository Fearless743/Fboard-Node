package tracker

import "testing"

func copyCum(src map[int][2]int64) map[int][2]int64 {
	dst := make(map[int][2]int64, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// TestIdleSnapshotDoesNotPurgeLastSeen verifies that a stream of cumulative
// snapshots with zero deltas (the kernel's idle path) does not let the
// 60th-call purge wipe lastSeen. If it did, the next real delta would be
// double-counted as the full historical total.
func TestIdleSnapshotDoesNotPurgeLastSeen(t *testing.T) {
	tr := New()
	base := map[int][2]int64{1: {100, 200}}

	tr.Process(copyCum(base), nil, 0)
	if got := tr.lastSeen[1]; got != [2]int64{100, 200} {
		t.Fatalf("initial lastSeen = %v", got)
	}
	tr.FlushTraffic() // first report consumed, pending is empty

	// 120 idle ticks with fresh copies of the same cumulative snapshot.
	for i := 0; i < 120; i++ {
		tr.Process(copyCum(base), nil, 0)
	}
	if got := tr.lastSeen[1]; got != [2]int64{100, 200} {
		t.Fatalf("lastSeen after idle ticks = %v, want [100 200]", got)
	}

	// A real delta is measured against the retained baseline: 130 comes in,
	// 100 was already seen → pending delta is 30, not 130.
	tr.Process(map[int][2]int64{1: {130, 200}}, nil, 1)
	if got := tr.pendingTraffic[1]; got != [2]int64{30, 0} {
		t.Fatalf("pending delta after reconnect = %v, want [30 0]", got)
	}
}
