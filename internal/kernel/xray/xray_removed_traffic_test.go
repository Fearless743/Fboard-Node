package xray

import (
	"context"
	"testing"

	"github.com/fearless743/fboard-node/internal/model"
)

func TestGetUserTrafficIdleExcludesRemovedUsers(t *testing.T) {
	x := &Xray{
		limitDispatcher: &LimitDispatcher{},
		users:           []model.UserSpec{{ID: 1}},
		cumTraffic: map[int][2]int64{
			1: {100, 200},
			2: {300, 400}, // removed user left behind in cumTraffic
		},
	}
	x.running.Store(true)

	traffic, alive, conns, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic: %v", err)
	}
	if alive != nil || conns != 0 {
		t.Fatalf("idle path alive=%v conns=%d, want nil/0", alive, conns)
	}
	if got := traffic[1]; got != [2]int64{100, 200} {
		t.Fatalf("active user traffic = %v, want [100 200]", got)
	}
	if _, ok := traffic[2]; ok {
		t.Fatal("removed user 2 must not appear in idle traffic snapshot")
	}
}

func TestPurgeUserTrafficLockedClearsRemovedUser(t *testing.T) {
	x := &Xray{
		cumTraffic: map[int][2]int64{
			1: {10, 20},
			2: {30, 40},
		},
		statKeyCache: map[int][2]string{
			2: {"k2u", "k2d"},
		},
	}
	x.purgeUserTrafficLocked([]int{2})
	if _, ok := x.cumTraffic[2]; ok {
		t.Fatal("removed user traffic must be deleted from cumTraffic")
	}
	if _, ok := x.statKeyCache[2]; ok {
		t.Fatal("removed user stat key cache must be deleted")
	}
	if got := x.cumTraffic[1]; got != [2]int64{10, 20} {
		t.Fatalf("kept user traffic = %v, want [10 20]", got)
	}
}
