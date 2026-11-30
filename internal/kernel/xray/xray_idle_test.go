package xray

import (
	"context"
	"testing"

	"github.com/fearless743/fboard-node/internal/model"
)

func TestGetUserTrafficIdleKeepsCumulativeSnapshot(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	ld := newTestDispatcher()
	ld.connCount.Store(0)

	x, mgr := newStatsBackedXray(t, users, ld)
	up := mustRegisterCounter(t, mgr, counterName(1, "uplink"))
	down := mustRegisterCounter(t, mgr, counterName(1, "downlink"))
	up.Add(100)
	down.Add(200)

	// First poll with a connection: counter values are consumed into cumTraffic.
	ld.connCount.Store(1)
	traffic, _, n, err := x.GetUserTraffic(context.Background())
	if err != nil || n != 1 || traffic[1] != [2]int64{100, 200} {
		t.Fatalf("first poll: traffic=%v conns=%d err=%v", traffic, n, err)
	}

	// Idle poll: no counter reads, but cumTraffic must be returned so the
	// tracker keeps lastSeen (otherwise a later reconnect double-reports).
	ld.connCount.Store(0)
	traffic, _, n, err = x.GetUserTraffic(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("idle poll: conns=%d err=%v", n, err)
	}
	if traffic == nil {
		t.Fatal("idle poll returned nil traffic")
	}
	if got := traffic[1]; got != [2]int64{100, 200} {
		t.Fatalf("idle poll traffic[1] = %v, want [100 200]", got)
	}

	// Idle poll must not consume counters: add more traffic while idle.
	up.Add(30)

	// Reconnect: the deferred 30 is picked up on top of the 100/200 baseline.
	ld.connCount.Store(1)
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("reconnect poll: %v", err)
	}
	if got := traffic[1]; got != [2]int64{130, 200} {
		t.Fatalf("reconnect traffic[1] = %v, want [130 200]", got)
	}
}
