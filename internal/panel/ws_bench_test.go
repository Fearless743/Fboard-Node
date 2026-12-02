package panel

import (
	"encoding/json"
	"strconv"
	"testing"
)

// benchUsers builds a 1000-user sync.users payload — the shape that dominates
// decode cost when the panel pushes a full user sync.
func benchUsers(n int) []byte {
	users := make([]User, n)
	for i := range users {
		users[i] = User{ID: i + 1, UUID: strconv.Itoa(i), SpeedLimit: 100, DeviceLimit: 3}
	}
	data, _ := json.Marshal(syncUsersPayload{Users: users, NodeID: 7, Timestamp: 1})
	return data
}

// BenchmarkWSDecodeSyncUsers measures the per-event decode cost of a full
// user sync over WS (strict JSON first, weak mapstructure fallback).
func BenchmarkWSDecodeSyncUsers(b *testing.B) {
	data := benchUsers(1000)
	w := &WSClient{onEvent: func(WSEvent) {}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.handleDataEvent(wsMessage{Event: WSEventSyncUsers, Data: data})
	}
}
