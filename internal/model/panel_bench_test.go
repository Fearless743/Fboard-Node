package model

import (
	"strconv"
	"testing"

	"github.com/fearless743/fboard-node/internal/panel"
)

var benchUserSpecs []UserSpec

// BenchmarkUserSpecsFromPanel records the cost of one full user-list
// conversion (1000 users). Both indexed-write and append variants were
// measured and were equivalent (1 alloc, ~40 KB), so the simpler append form
// was kept.
func BenchmarkUserSpecsFromPanel(b *testing.B) {
	users := make([]panel.User, 1000)
	for i := range users {
		users[i] = panel.User{
			ID:          i + 1,
			UUID:        "uuid-" + strconv.Itoa(i),
			SpeedLimit:  100,
			DeviceLimit: 3,
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchUserSpecs = UserSpecsFromPanel(users)
	}
}
