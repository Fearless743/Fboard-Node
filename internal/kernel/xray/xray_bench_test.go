package xray

import "testing"

// BenchmarkStatKeysCached measures the optimized path: per-user counter keys
// are built once and reused on every poll.
func BenchmarkStatKeysCached(b *testing.B) {
	x := &Xray{statKeyCache: make(map[int][2]string)}
	const users = 1000
	for i := 0; i < users; i++ {
		x.statKeys(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		x.statKeys(i % users)
	}
}

// BenchmarkStatKeysRebuilt measures the old path: two string concatenations
// per user on every aggregateStats() call. userEmail itself is cached, so this
// isolates the cost the statKeys cache removes.
func BenchmarkStatKeysRebuilt(b *testing.B) {
	const users = 1000
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		email := userEmail(i % users)
		_ = "user>>>" + email + ">>>traffic>>>uplink"
		_ = "user>>>" + email + ">>>traffic>>>downlink"
	}
}
