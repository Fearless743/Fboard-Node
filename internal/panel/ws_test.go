package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeWSServer simulates a minimal Workerman-style WS server for testing.
// It authenticates via the Authorization: Bearer header (legacy query token
// still accepted), sends auth.success, then delivers events until disconnect.
func fakeWSServer(t *testing.T, events []wsMessage) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Token comes from the Bearer header; legacy query token remains valid.
		q := r.URL.Query()
		token := q.Get("token")
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			token = strings.TrimPrefix(auth, "Bearer ")
		}
		if token == "" || q.Get("machine_id") == "" {
			http.Error(w, "missing auth params", http.StatusUnauthorized)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Logf("upgrade error: %v", err)
			return
		}
		defer conn.Close()

		// Send auth.success
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}

		// Send test events
		for _, evt := range events {
			time.Sleep(50 * time.Millisecond)
			if err := conn.WriteJSON(evt); err != nil {
				return
			}
		}

		// Handle pongs/messages until connection closes
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			if msg.Event == "pong" {
				// Client pong — acknowledged
			}
		}
	}))
}

func TestDeriveWSURL(t *testing.T) {
	cases := []struct {
		panel    string
		override string
		want     string
	}{
		{"https://panel.example.com", "", "wss://panel.example.com/ws"},
		{"https://panel.example.com/", "", "wss://panel.example.com/ws"},
		{"http://127.0.0.1:7001", "", "ws://127.0.0.1:7001/ws"},
		{"https://panel.example.com/sub", "", "wss://panel.example.com/sub/ws"},
		{"https://panel.example.com", "wss://ws.example.com:8076", "wss://ws.example.com:8076"},
		{"bogus", "", ""},
	}
	for _, c := range cases {
		if got := DeriveWSURL(c.panel, c.override); got != c.want {
			t.Errorf("DeriveWSURL(%q, %q) = %q, want %q", c.panel, c.override, got, c.want)
		}
	}
}

func TestParseAuthSuccess(t *testing.T) {
	data, _ := json.Marshal(map[string]interface{}{
		"machine_id": 3,
		"node_ids":   []int{7},
		"nodes":      []MachineNode{{ID: 7, Type: "vless", Name: "n7"}},
		"base_config": map[string]interface{}{
			"push_interval": 45,
		},
	})
	info, err := parseAuthSuccess(wsMessage{Event: "auth.success", Data: data})
	if err != nil {
		t.Fatalf("parseAuthSuccess: %v", err)
	}
	if info.MachineID != 3 {
		t.Errorf("MachineID = %d, want 3", info.MachineID)
	}
	if len(info.Nodes) != 1 || info.Nodes[0].ID != 7 {
		t.Errorf("Nodes = %+v, want [{ID:7}]", info.Nodes)
	}
	if info.PushInterval != 45 {
		t.Errorf("PushInterval = %d, want 45", info.PushInterval)
	}

	// Legacy shape without nodes list falls back to node_ids.
	legacy, _ := json.Marshal(map[string]interface{}{
		"machine_id": 3,
		"node_ids":   []int{9},
	})
	info, err = parseAuthSuccess(wsMessage{Event: "auth.success", Data: legacy})
	if err != nil {
		t.Fatalf("parseAuthSuccess legacy: %v", err)
	}
	if len(info.Nodes) != 1 || info.Nodes[0].ID != 9 {
		t.Errorf("legacy Nodes = %+v, want [{ID:9}]", info.Nodes)
	}
}

func TestParseAuthSuccessRejectsMalformed(t *testing.T) {
	if _, err := parseAuthSuccess(wsMessage{Event: "auth.success", Data: []byte("{not json")}); err == nil {
		t.Fatal("malformed auth.success payload must be rejected to avoid stopping all nodes")
	}
}

func TestWSClient_ConnectAndReceiveDataEvents(t *testing.T) {
	configPayload := syncConfigPayload{
		Config:    NodeConfig{Protocol: "vless", ServerPort: 443},
		Timestamp: 1234,
	}
	usersPayload := syncUsersPayload{
		Users:     []User{{ID: 1, UUID: "abc", SpeedLimit: 100, DeviceLimit: 3}},
		Timestamp: 1235,
	}

	configData, _ := json.Marshal(configPayload)
	usersData, _ := json.Marshal(usersPayload)

	events := []wsMessage{
		{Event: WSEventSyncConfig, Data: configData},
		{Event: WSEventSyncUsers, Data: usersData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{MachineID: 9}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for events
	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for events, got %d", n)
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if len(received) != 2 {
		t.Fatalf("expected 2 events, got %d", len(received))
	}

	// Verify config event
	if received[0].Type != WSEventSyncConfig {
		t.Errorf("event[0].Type = %q, want %q", received[0].Type, WSEventSyncConfig)
	}
	if received[0].Config == nil {
		t.Fatal("event[0].Config is nil")
	}
	if received[0].Config.Protocol != "vless" {
		t.Errorf("config.Protocol = %q, want %q", received[0].Config.Protocol, "vless")
	}
	if received[0].Config.ServerPort != 443 {
		t.Errorf("config.ServerPort = %d, want 443", received[0].Config.ServerPort)
	}

	// Verify users event
	if received[1].Type != WSEventSyncUsers {
		t.Errorf("event[1].Type = %q, want %q", received[1].Type, WSEventSyncUsers)
	}
	if len(received[1].Users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(received[1].Users))
	}
	if received[1].Users[0].UUID != "abc" {
		t.Errorf("user.UUID = %q, want %q", received[1].Users[0].UUID, "abc")
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true while server is running")
	}
}

func TestWSClient_ReconnectOnDisconnect(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	connectCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}

		mu.Lock()
		connectCount++
		count := connectCount
		mu.Unlock()

		// Send auth.success
		conn.WriteJSON(wsMessage{Event: "auth.success"})

		// Close immediately on first connection to trigger reconnect
		if count == 1 {
			conn.Close()
			return
		}

		// Keep second connection alive
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "reconnect-token", 1, WSClientConfig{MachineID: 9}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go ws.Run(ctx)

	// Wait for reconnection
	deadline := time.After(4 * time.Second)
	for {
		mu.Lock()
		n := connectCount
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("expected at least 2 connections, got %d", connectCount)
			mu.Unlock()
		case <-time.After(100 * time.Millisecond):
		}
	}

	if !ws.IsConnected() {
		t.Error("expected IsConnected() = true after reconnect")
	}
}

func TestWSClient_LegacyQueryTokenFallback(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var attempts atomic.Int32
	var legacyAttempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		// Old panel (pre-d0b17ea): only the ?token= query authenticates.
		if r.URL.Query().Get("token") != "tok" {
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		legacyAttempts.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.WriteJSON(wsMessage{Event: "auth.success"}); err != nil {
			return
		}
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "tok", 1, WSClientConfig{MachineID: 9}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.After(2 * time.Second)
	for !ws.IsConnected() {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for legacy query-token handshake")
		case <-time.After(50 * time.Millisecond):
		}
	}

	if !ws.legacyTokenQuery.Load() {
		t.Fatal("expected legacy query-token auth to be latched")
	}
	if got := legacyAttempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 legacy handshake, got %d", got)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("expected 2 handshakes (Bearer probe + legacy retry), got %d", got)
	}
}

func TestWSClient_BearerAuthKeepsTokenOutOfURL(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var sawTokenQuery atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "" {
			sawTokenQuery.Store(true)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(wsMessage{Event: "auth.success"})
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "tok", 1, WSClientConfig{MachineID: 9}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for !ws.IsConnected() {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for Bearer handshake")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if sawTokenQuery.Load() {
		t.Fatal("Bearer-capable panels must never receive the token in the URL")
	}
	if ws.legacyTokenQuery.Load() {
		t.Fatal("legacy auth must not latch for a Bearer-capable panel")
	}
}

func TestWSClient_FallbackWhenNoServer(t *testing.T) {
	ws := NewWSClient("ws://127.0.0.1:19999", "fallback-token", 1, WSClientConfig{MachineID: 9}, func(WSEvent) {}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	go ws.Run(ctx)

	time.Sleep(500 * time.Millisecond)
	if ws.IsConnected() {
		t.Error("expected IsConnected() = false when no server")
	}
}

func TestWSClient_UserDeltaEvent(t *testing.T) {
	deltaPayload := syncUserDeltaPayload{
		Action:    "add",
		Users:     []User{{ID: 42, UUID: "delta-uuid"}},
		Timestamp: 1236,
	}
	deltaData, _ := json.Marshal(deltaPayload)

	events := []wsMessage{
		{Event: WSEventSyncUserDelta, Data: deltaData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "delta-token", 1, WSClientConfig{MachineID: 9}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("timed out waiting for delta event")
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if received[0].Type != WSEventSyncUserDelta {
		t.Errorf("event.Type = %q, want %q", received[0].Type, WSEventSyncUserDelta)
	}
	if received[0].DeltaAction != "add" {
		t.Errorf("event.DeltaAction = %q, want %q", received[0].DeltaAction, "add")
	}
	if len(received[0].DeltaUsers) != 1 || received[0].DeltaUsers[0].ID != 42 {
		t.Errorf("unexpected DeltaUsers: %+v", received[0].DeltaUsers)
	}
}

func TestWSClient_EmptyUsersFullSyncIsDelivered(t *testing.T) {
	// Full user sync with an empty list must reach the handler so the node can
	// clear stale accounts while REST polling is skipped under an active WS.
	usersPayload := syncUsersPayload{
		Users:     []User{},
		NodeID:    7,
		Timestamp: 999,
	}
	usersData, _ := json.Marshal(usersPayload)

	events := []wsMessage{
		{Event: WSEventSyncUsers, Data: usersData},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{MachineID: 9}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("empty sync.users was dropped; got %d events (want 1 full clear)", n)
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if received[0].Type != WSEventSyncUsers {
		t.Fatalf("Type = %q, want %q", received[0].Type, WSEventSyncUsers)
	}
	if received[0].Users == nil {
		t.Fatal("Users is nil; want non-nil empty slice for full clear")
	}
	if len(received[0].Users) != 0 {
		t.Fatalf("len(Users) = %d, want 0", len(received[0].Users))
	}
	if received[0].NodeID != 7 {
		t.Fatalf("NodeID = %d, want 7", received[0].NodeID)
	}
}

// TestWSClient_WeaklyTypedPayloadFallback verifies that legacy panels sending
// loosely-typed values (numbers as strings) still decode: strict JSON decoding
// fails on them and the weak mapstructure decoder takes over.
func TestWSClient_WeaklyTypedPayloadFallback(t *testing.T) {
	// server_port and device_limit arrive as JSON strings — strict decoding
	// of syncConfigPayload/syncUsersPayload would fail on these.
	raw := []byte(`{"config":{"protocol":"vless","server_port":"443"},"timestamp":1,"node_id":7}`)
	events := []wsMessage{
		{Event: WSEventSyncConfig, Data: raw},
	}
	server := fakeWSServer(t, events)
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")

	var mu sync.Mutex
	var received []WSEvent

	ws := NewWSClient("ws://"+host, "test-token", 1, WSClientConfig{MachineID: 9}, func(event WSEvent) {
		mu.Lock()
		received = append(received, event)
		mu.Unlock()
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go ws.Run(ctx)

	deadline := time.After(1500 * time.Millisecond)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for weak payload event, got %d", n)
		case <-time.After(50 * time.Millisecond):
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("expected 1 event, got %d", len(received))
	}
	if received[0].Config == nil {
		t.Fatal("weakly-typed config payload was dropped")
	}
	if received[0].Config.Protocol != "vless" {
		t.Errorf("protocol = %q, want vless", received[0].Config.Protocol)
	}
	if received[0].Config.ServerPort != 443 {
		t.Errorf("server_port = %d, want 443 (string must be coerced)", received[0].Config.ServerPort)
	}
	if received[0].NodeID != 7 {
		t.Errorf("node_id = %d, want 7", received[0].NodeID)
	}
}

// TestWSClient_PanickingHandlerReconnects ensures a panic raised while
// handling one panel's message cannot crash the node process (which would
// stop the nodes of every other panel instance). The client must drop that
// connection and reconnect instead.
func TestWSClient_PanickingHandlerReconnects(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	var mu sync.Mutex
	connectCount := 0

	configData, _ := json.Marshal(syncConfigPayload{
		Config:    NodeConfig{Protocol: "vless", ServerPort: 443},
		Timestamp: 1,
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		mu.Lock()
		connectCount++
		count := connectCount
		mu.Unlock()

		conn.WriteJSON(wsMessage{Event: "auth.success"})
		// Every connection triggers the panicking handler.
		conn.WriteJSON(wsMessage{Event: WSEventSyncConfig, Data: configData})
		if count == 1 {
			time.Sleep(100 * time.Millisecond)
			return // client should have dropped the connection after the panic
		}
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "http://")
	ws := NewWSClient("ws://"+host, "panic-token", 1, WSClientConfig{
		MachineID:      9,
		BackoffInitial: 10 * time.Millisecond,
		BackoffMax:     50 * time.Millisecond,
	}, func(WSEvent) {
		panic("handler exploded")
	}, nil, func() map[string]interface{} { return nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go ws.Run(ctx)

	deadline := time.After(4 * time.Second)
	for {
		mu.Lock()
		n := connectCount
		mu.Unlock()
		if n >= 2 {
			return // panic contained, client reconnected
		}
		select {
		case <-deadline:
			mu.Lock()
			t.Fatalf("client did not reconnect after handler panic; connections=%d", connectCount)
			mu.Unlock()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
