package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/nlog"
	"github.com/go-viper/mapstructure/v2"
	"github.com/gorilla/websocket"
)

// WSEvent types
const (
	WSEventSyncConfig    = "sync.config"
	WSEventSyncUsers     = "sync.users"
	WSEventSyncUserDelta = "sync.user.delta"
	WSEventSyncDevices   = "sync.devices"   // panel → node: global device state
	WSEventSyncNodes     = "sync.nodes"     // panel → machine: node list changed
	WSEventReportDevices = "report.devices" // node → panel: report device snapshot
	WSEventSyncUpgrade   = "sync.upgrade"   // panel → node: upgrade binary
	WSEventSyncRestart   = "sync.restart"   // panel → node: legacy; mapped to kernel restart
	WSEventSyncKernel    = "sync.kernel"    // panel → machine: kernel stop/start/reload/restart
	WSEventNodeStatus    = "node.status"    // node → panel: traffic + alive + online + status + metrics
	WSEventMachineStatus = "machine.status" // machine → panel: load + version + kernel aggregate
)

// WSEvent is a parsed data event delivered to the service layer.
type WSEvent struct {
	Type        string
	Config      *NodeConfig
	Users       []User
	DeltaAction string // "add" or "remove" (only for sync.user.delta)
	DeltaUsers  []User // users affected by the delta

	// Device sync fields
	DeviceUsers map[int][]string // userID -> IPs (for sync.devices)
	NodeID      int

	// Machine node discovery fields (for sync.nodes)
	Nodes []MachineNode

	// Remote upgrade fields (for sync.upgrade)
	UpgradeChecksum string // optional sha256 of the release archive
}

// WSStatusChange notifies the service when WS connectivity changes.
type WSStatusChange struct {
	Connected bool
}

// wsMessage is the JSON envelope for all WS messages.
type wsMessage struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp,omitempty"`
}

// Payload structures for data events.
type syncConfigPayload struct {
	Config    NodeConfig `json:"config"`
	Timestamp int64      `json:"timestamp"`
	NodeID    int        `json:"node_id"`
}

type syncUsersPayload struct {
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

type syncUserDeltaPayload struct {
	Action    string `json:"action"`
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncDevicesPayload carries global device state from panel.
type syncDevicesPayload struct {
	Users     map[int][]string `json:"users"`
	Timestamp int64            `json:"timestamp"`
	NodeID    int              `json:"node_id"`
}

// syncUpgradePayload carries version info for remote upgrade.
type syncUpgradePayload struct {
	Version   string `json:"version"`
	Checksum  string `json:"checksum,omitempty"` // optional sha256 of release archive
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncRestartPayload carries restart request data.
type syncRestartPayload struct {
	RequestedNodeID int   `json:"requested_node_id"`
	Timestamp       int64 `json:"timestamp"`
	NodeID          int   `json:"node_id"`
}

// syncKernelPayload carries remote kernel lifecycle action for a machine.
// action ∈ stop|start|reload|restart
type syncKernelPayload struct {
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	Timestamp int64  `json:"timestamp"`
}

// syncNodesPayload carries the updated node list for a machine.
type syncNodesPayload struct {
	Nodes []MachineNode `json:"nodes"`
}

// WSClientConfig holds WebSocket client tuning options.
type WSClientConfig struct {
	StatusInterval   time.Duration
	HandshakeTimeout time.Duration
	BackoffInitial   time.Duration
	BackoffMax       time.Duration
	MachineID        int
}

// authSuccessPayload mirrors the panel WS auth.success data (machine mode).
type authSuccessPayload struct {
	MachineID  int           `json:"machine_id"`
	NodeIDs    []int         `json:"node_ids"`
	Nodes      []MachineNode `json:"nodes"`
	BaseConfig struct {
		PushInterval int `json:"push_interval"`
		PullInterval int `json:"pull_interval"`
	} `json:"base_config"`
}

// DeriveWSURL builds the WS endpoint from the panel HTTP(S) URL.
// https://panel.example.com → wss://panel.example.com/ws
// http://127.0.0.1:7001 → ws://127.0.0.1:7001/ws
// An explicit override (ws.url) takes precedence when non-empty.
func DeriveWSURL(panelURL, override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return strings.TrimRight(s, "/")
	}
	u, err := url.Parse(strings.TrimSpace(panelURL))
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := "wss"
	if strings.ToLower(u.Scheme) == "http" {
		scheme = "ws"
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	return scheme + "://" + u.Host + path + "/ws"
}

// WSClient connects to the panel's Workerman WS server using native WebSocket.
// Authentication is sent primarily via the Authorization: Bearer header.
// Panels released before Bearer support (Fboard < d0b17ea) only read the token
// from the query string, so a rejected Bearer handshake is retried once with
// ?token= and that mode is latched for subsequent reconnects.
// Per-node events carry node_id.
type WSClient struct {
	wsURL    string // base WS URL, e.g. ws://panel.example.com:8076
	token    string
	nodeID   int
	onEvent  func(WSEvent)
	onStatus func(WSStatusChange)
	onPing   func() map[string]interface{}
	onAuth   func(AuthInfo)

	cfg WSClientConfig

	connected atomic.Bool

	// legacyTokenQuery latches once a panel has accepted the pre-d0b17ea
	// query-token handshake, so reconnects skip the doomed Bearer-only attempt.
	legacyTokenQuery atomic.Bool

	// writeCh allows sending messages from outside the connect loop.
	// It is set in connect() and cleared on disconnect.
	writeCh chan wsMessage
}

// NewWSClient creates a new WebSocket client.
// wsURL is the base WebSocket URL (e.g. "ws://panel.example.com:8076").
// token authenticates the machine; MachineID must be set on cfg.
// nodeID is retained for optional single-node status helpers.
func NewWSClient(wsURL string, token string, nodeID int, cfg WSClientConfig, onEvent func(WSEvent), onStatus func(WSStatusChange), onPing func() map[string]interface{}) *WSClient {
	// Apply defaults
	if cfg.StatusInterval == 0 {
		cfg.StatusInterval = 10 * time.Second
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.BackoffInitial == 0 {
		cfg.BackoffInitial = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 60 * time.Second
	}
	return &WSClient{
		wsURL:    wsURL,
		token:    token,
		nodeID:   nodeID,
		cfg:      cfg,
		onEvent:  onEvent,
		onStatus: onStatus,
		onPing:   onPing,
	}
}

func (w *WSClient) IsConnected() bool { return w.connected.Load() }

// SetOnAuth registers the callback for WS auth.success (initial machine state).
func (w *WSClient) SetOnAuth(fn func(AuthInfo)) { w.onAuth = fn }

// recoverPanic converts a panic raised while handling panel data into a log
// line. A single node process may host several panel instances; a malformed
// message or a buggy callback for one panel must never take the whole process
// (and thus the kernels of the other panels) down with it.
//
// Callers that want the connection rebuilt after a panic should also drop it;
// recovering alone leaves the WS loop running with stale per-connection state.
func recoverPanic(where string) {
	r := recover()
	if r == nil {
		return
	}
	nlog.Core().Error("ws: recovered panic",
		"where", where,
		"panic", fmt.Sprint(r),
		"stack", string(debug.Stack()),
	)
}

func (w *WSClient) notifyStatus(connected bool) {
	if w.onStatus == nil {
		return
	}
	defer recoverPanic("status callback")
	w.onStatus(WSStatusChange{Connected: connected})
}

// parseAuthSuccess converts an auth.success message into AuthInfo.
func parseAuthSuccess(msg wsMessage) (AuthInfo, error) {
	var p authSuccessPayload
	if len(msg.Data) > 0 {
		if err := json.Unmarshal(msg.Data, &p); err != nil {
			return AuthInfo{}, fmt.Errorf("invalid auth.success payload: %w", err)
		}
	}
	nodes := p.Nodes
	if len(nodes) == 0 && len(p.NodeIDs) > 0 {
		nodes = make([]MachineNode, 0, len(p.NodeIDs))
		for _, id := range p.NodeIDs {
			nodes = append(nodes, MachineNode{ID: id})
		}
	}
	return AuthInfo{
		MachineID:    p.MachineID,
		Nodes:        nodes,
		PushInterval: p.BaseConfig.PushInterval,
		PullInterval: p.BaseConfig.PullInterval,
	}, nil
}

func (w *WSClient) emitAuth(msg wsMessage) {
	if w.onAuth == nil {
		return
	}
	defer recoverPanic("auth callback")
	auth, err := parseAuthSuccess(msg)
	if err != nil {
		// 畸形 auth.success 会得到空 Nodes；onWSAuth 会把空列表当作显式移除，
		// 一条坏消息即可停掉本机全部内核，因此必须在此丢弃。
		nlog.Core().Warn("ws: invalid auth.success payload ignored", "error", err)
		return
	}
	w.onAuth(auth)
}

// Run connects and reconnects until ctx is cancelled.
func (w *WSClient) Run(ctx context.Context) {
	backoff := w.cfg.BackoffInitial
	for {
		start := time.Now()
		err := w.safeConnect(ctx)

		wasConnected := w.connected.Swap(false)
		if wasConnected {
			w.notifyStatus(false)
		}

		if err != nil {
			nlog.Core().Warn("ws disconnected", "error", err)
			if !wasConnected {
				w.notifyStatus(false)
			}
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		// Reset backoff if the connection was up for a meaningful duration.
		if time.Since(start) > 2*time.Minute {
			backoff = w.cfg.BackoffInitial
		}

		// Apply exponential backoff with jitter to prevent thundering herd.
		jitter := time.Duration(rand.Int63n(int64(backoff / 5)))
		wait := backoff + jitter

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < w.cfg.BackoffMax {
			backoff = min(backoff*2, w.cfg.BackoffMax)
		}
	}
}

// safeConnect runs one connection attempt, turning a panic into an ordinary
// error so the reconnect/backoff loop keeps running instead of crashing the
// process (and every other panel instance hosted by it).
func (w *WSClient) safeConnect(ctx context.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			nlog.Core().Error("ws: recovered panic during connect",
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
			err = fmt.Errorf("panic during connect: %v", r)
		}
	}()
	return w.connect(ctx)
}

// wsHandshakeError marks a failure during the WebSocket handshake (dial or
// initial auth), where an old panel that only reads ?token= would reject a
// Bearer-only request. retryQuery reports whether the query-token retry is
// worth attempting.
type wsHandshakeError struct {
	err        error
	retryQuery bool
}

func (e *wsHandshakeError) Error() string { return e.err.Error() }
func (e *wsHandshakeError) Unwrap() error { return e.err }

// isEarlyClose reports whether err looks like the peer closing the connection
// during the handshake, which is how a pre-Bearer Workerman panel rejects a
// request whose token is only in the Authorization header.
func isEarlyClose(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, websocket.ErrBadHandshake)
}

// connect makes one connection using the auth style the panel last accepted.
// If a Bearer-only handshake fails and the panel may be an older build, retry
// once with the token in the query string and latch it on success.
func (w *WSClient) connect(ctx context.Context) error {
	legacy := w.legacyTokenQuery.Load()
	err := w.connectOnce(ctx, legacy)
	if err == nil {
		return nil
	}
	if legacy || w.token == "" || ctx.Err() != nil {
		return err
	}

	var hs *wsHandshakeError
	if !errors.As(err, &hs) || !hs.retryQuery {
		return err
	}

	retryErr := w.connectOnce(ctx, true)
	if retryErr == nil {
		return nil
	}
	if w.legacyTokenQuery.Load() {
		// The legacy handshake authenticated; the session failed later, so
		// surface that error instead of the initial Bearer rejection.
		return retryErr
	}
	nlog.Core().Debug("ws: legacy query-token handshake also failed", "error", retryErr)
	return err
}

// latchLegacyAuth remembers that the panel accepted the query-token
// handshake, so reconnects go straight to that form instead of probing Bearer
// first (which old panels reject with a closed handshake / 502).
func (w *WSClient) latchLegacyAuth() {
	if w.legacyTokenQuery.CompareAndSwap(false, true) {
		nlog.Core().Info("ws: panel only accepts legacy query-token auth; switched to compatible handshake")
	}
}

func (w *WSClient) connectOnce(ctx context.Context, useQueryToken bool) error {
	u, err := url.Parse(w.wsURL)
	if err != nil {
		return fmt.Errorf("parse ws url: %w", err)
	}
	q := u.Query()
	// 凭据优先走 Authorization: Bearer 头；machine_id 仅用于路由，不是秘密。
	// 旧面板（Fboard < d0b17ea）只认 query token，因此回退时需要显式带上。
	q.Set("machine_id", strconv.Itoa(w.cfg.MachineID))
	if useQueryToken && w.token != "" {
		q.Set("token", w.token)
	}
	u.RawQuery = q.Encode()

	nlog.Core().Debug("ws connecting", "host", u.Host, "path", u.Path)

	dialer := websocket.Dialer{
		HandshakeTimeout: w.cfg.HandshakeTimeout,
	}
	header := http.Header{}
	if w.token != "" {
		header.Set("Authorization", "Bearer "+w.token)
	}
	conn, resp, err := dialer.DialContext(ctx, u.String(), header)
	if err != nil {
		// Surface the HTTP status so a mis-proxied /ws (404/426/403 from
		// nginx/Caddy instead of 101) is diagnosable from node logs alone.
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return &wsHandshakeError{
				err: fmt.Errorf("dial: websocket handshake failed (http %s to %s://%s%s, body: %s): %w",
					resp.Status, u.Scheme, u.Host, u.Path, strings.TrimSpace(string(body)), err),
				retryQuery: w.token != "",
			}
		}
		return &wsHandshakeError{
			err:        fmt.Errorf("dial: %w", err),
			retryQuery: w.token != "" && isEarlyClose(err),
		}
	}
	defer conn.Close()

	conn.SetReadLimit(10 << 20) // 10MB max message size

	// Both panel implementations push an application-level "ping" every 55s.
	// Use 3x that as a read deadline: a half-open or black-holed connection is
	// then detected in minutes instead of being left to TCP keepalive, while a
	// server that misses one or two pings is not disconnected prematurely.
	const readTimeout = 3 * 55 * time.Second
	if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return fmt.Errorf("set read deadline: %w", err)
	}

	// Read first message — expect auth.success or error
	var firstMsg wsMessage
	if err := conn.ReadJSON(&firstMsg); err != nil {
		return fmt.Errorf("read auth response: %w", err)
	}
	nlog.Core().Debug("ws recv", "event", firstMsg.Event, "bytes", len(firstMsg.Data))

	if firstMsg.Event == "error" {
		var errData struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(firstMsg.Data, &errData); err != nil {
			return fmt.Errorf("auth failed (unable to parse error: %v)", err)
		}
		return &wsHandshakeError{
			err:        fmt.Errorf("auth failed: %s", errData.Message),
			retryQuery: w.token != "",
		}
	}

	if firstMsg.Event != "auth.success" {
		// It might be a data event already (server pushed sync before auth.success)
		// Process it and continue
		if useQueryToken {
			w.latchLegacyAuth()
		}
		w.connected.Store(true)
		w.notifyStatus(true)
		w.handleMessage(firstMsg)
	} else {
		if useQueryToken {
			w.latchLegacyAuth()
		}
		w.connected.Store(true)
		w.notifyStatus(true)
		w.emitAuth(firstMsg)
	}

	// Ping interval: send pong responses to server pings.
	// We also use this timer to trigger periodic status pushes.
	reportTicker := time.NewTicker(w.cfg.StatusInterval)
	defer reportTicker.Stop()

	// Client-side control pings keep NAT/firewall mappings alive and elicit
	// pongs even when the panel has no data to push. Liveness does not depend
	// on the pong: the read deadline above is refreshed on every inbound
	// message, so panels that only send their 55s app-level ping stay compatible.
	pingTicker := time.NewTicker(30 * time.Second)
	defer pingTicker.Stop()

	// writeCh decouples data collection from network I/O.
	writeCh := make(chan wsMessage, 16)
	w.writeCh = writeCh
	defer func() { w.writeCh = nil }()

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Last-resort guard: a panic anywhere in the read path must not take
		// the process down. The connection is abandoned and Run reconnects.
		defer func() {
			if r := recover(); r != nil {
				nlog.Core().Error("ws: recovered panic in read loop",
					"panic", fmt.Sprint(r),
					"stack", string(debug.Stack()),
				)
				select {
				case errCh <- fmt.Errorf("panic in read loop: %v", r):
				default:
				}
			}
		}()
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			// Any inbound traffic proves the connection is alive.
			_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
			// 即使 Debug 被过滤，string(msg.Data) 也会为最大 10MB 的消息分配内存。
			nlog.Core().Debug("ws recv", "event", msg.Event, "bytes", len(msg.Data))
			if !w.dispatch(msg) {
				// Handler panicked: drop this connection so state is rebuilt
				// from a fresh full-sync on reconnect.
				select {
				case errCh <- fmt.Errorf("event handler panicked: %s", msg.Event):
				default:
				}
				return
			}
			if msg.Event == "ping" {
				select {
				case writeCh <- wsMessage{Event: "pong"}:
				default:
					nlog.Core().Warn("ws write channel full, skipping pong")
				}
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			// 读循环可能阻塞在 ReadJSON（读超时为 3×55s），先强制读 deadline
			// 让它退出，再等待 done，否则关机最长会卡 165 秒并泄漏 goroutine。
			_ = conn.SetReadDeadline(time.Now())
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = conn.WriteMessage(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				nlog.Core().Warn("ws read loop did not exit within 5s after cancel")
			}
			return nil

		case err := <-errCh:
			return fmt.Errorf("read: %w", err)

		case <-pingTicker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return fmt.Errorf("ping: %w", err)
			}

		case <-reportTicker.C:
			// Send periodic node.status via WebSocket
			if w.onPing != nil {
				msg := wsMessage{Event: "node.status"}
				if stats := safePing(w.onPing); stats != nil {
					data, _ := json.Marshal(stats)
					msg.Data = data
					msg.Timestamp = time.Now().Unix()
				}
				select {
				case writeCh <- msg:
				default:
					nlog.Core().Warn("ws write channel full, skipping status push (network slow?)")
				}
			}

		case msg := <-writeCh:
			// Perform the actual network write asynchronously in this loop.
			// Guard the payload copy: node.status grows with the user set and
			// string(msg.Data) would allocate it even when Debug is filtered.
			if nlog.DebugEnabled() {
				nlog.Core().Debug("ws send", "event", msg.Event, "data", string(msg.Data))
			}
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(msg); err != nil {
				return fmt.Errorf("write: %w", err)
			}
		}
	}
}

// dispatch hands one message to the consumer callback with panic isolation.
// It returns false when the callback panicked, so the caller can drop the
// connection and reconnect instead of continuing with possibly inconsistent
// state (and so one panel cannot crash the whole node process).
func (w *WSClient) dispatch(msg wsMessage) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			nlog.Core().Error("ws: recovered panic in event handler",
				"event", msg.Event,
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()),
			)
			ok = false
		}
	}()
	w.handleMessage(msg)
	return true
}

// safePing calls the status callback with panic isolation; a broken callback
// yields no stats for this tick instead of killing the process.
func safePing(fn func() map[string]interface{}) (stats map[string]interface{}) {
	defer recoverPanic("ping callback")
	return fn()
}

func (w *WSClient) handleMessage(msg wsMessage) {
	switch msg.Event {
	case "ping":
		// Server ping — handled by the pong timer reset above
		nlog.Core().Debug("ws received ping")

	case "auth.success":
		nlog.Core().Debug("ws auth confirmed")
		w.emitAuth(msg)

	case WSEventSyncConfig:
		w.handleDataEvent(msg)

	case WSEventSyncUsers:
		w.handleDataEvent(msg)

	case WSEventSyncUserDelta:
		w.handleDataEvent(msg)

	case WSEventSyncDevices:
		w.handleDataEvent(msg)

	case WSEventSyncNodes:
		w.handleDataEvent(msg)

	case WSEventSyncUpgrade:
		w.handleDataEvent(msg)

	case WSEventSyncRestart:
		w.handleDataEvent(msg)

	case WSEventSyncKernel:
		w.handleDataEvent(msg)

	default:
		nlog.Core().Debug("ws unknown event", "event", msg.Event)
	}
}

func (w *WSClient) handleDataEvent(msg wsMessage) {
	var event WSEvent
	event.Type = msg.Event

	// Helper to unmarshal and decode with weak Typing. Strict JSON decoding
	// runs first: it is several times faster than the two-pass mapstructure
	// path and handles every well-formed panel payload. The weak decoder is
	// only the fallback for legacy panels that send loosely-typed values
	// (numbers as strings, etc.).
	decodeData := func(data []byte, target interface{}) error {
		if err := json.Unmarshal(data, target); err == nil {
			return nil
		}
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		return decodeWeakRaw(raw, target)
	}

	switch msg.Event {
	case WSEventSyncConfig:
		nlog.Core().Debug("ws sync config event received")
		var p syncConfigPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode config payload", "error", err)
			return
		}
		if p.Config.Protocol == "" {
			nlog.Core().Warn("ws: config payload missing protocol")
			return
		}
		event.Config = &p.Config
		if p.NodeID > 0 {
			event.NodeID = p.NodeID
		} else if p.Config.NodeID > 0 {
			event.NodeID = p.Config.NodeID
		}

	case WSEventSyncUsers:
		nlog.Core().Debug("ws sync users event received")
		var p syncUsersPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		// Empty full sync is valid: panel may clear all users for this node.
		// Dropping it while WS is connected (REST poll skipped) leaves stale
		// accounts in the kernel indefinitely.
		if p.Users == nil {
			p.Users = []User{}
		}
		if len(p.Users) == 0 {
			nlog.Core().Info("ws: users payload empty (full clear)")
		}
		event.Users = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncUserDelta:
		nlog.Core().Debug("ws sync user delta event received")
		var p syncUserDeltaPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode user delta payload", "error", err)
			return
		}
		if p.Action == "" {
			nlog.Core().Warn("ws: user delta payload missing action")
			return
		}
		if len(p.Users) == 0 {
			nlog.Core().Warn("ws: user delta payload has no users")
			return
		}
		event.DeltaAction = p.Action
		event.DeltaUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncDevices:
		nlog.Core().Debug("ws sync devices event received")
		var p syncDevicesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		event.DeviceUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncNodes:
		nlog.Core().Info("ws sync nodes event received (machine node list changed)")
		var p syncNodesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode nodes payload", "error", err)
			return
		}
		// null/缺失 nodes 不是显式空列表，不能当作"移除全部节点"处理；
		// 只有显式的 [] 才允许立即停掉本机内核。
		if p.Nodes == nil {
			nlog.Core().Warn("ws: sync.nodes with null/missing nodes ignored")
			return
		}
		event.Nodes = p.Nodes

	case WSEventSyncUpgrade:
		nlog.Core().Info("ws remote upgrade event received")
		var p syncUpgradePayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode upgrade payload", "error", err)
			return
		}
		event.DeltaAction = p.Version
		event.UpgradeChecksum = p.Checksum

	case WSEventSyncRestart:
		nlog.Core().Info("ws remote restart event received (legacy; mapped to kernel restart)")
		var p syncRestartPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode restart payload", "error", err)
			return
		}
		event.DeltaAction = "restart"
		_ = p

	case WSEventSyncKernel:
		nlog.Core().Info("ws remote kernel event received")
		var p syncKernelPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode kernel payload", "error", err)
			return
		}
		if p.Action == "" {
			nlog.Core().Warn("ws: kernel payload missing action")
			return
		}
		event.DeltaAction = p.Action

	}

	w.onEvent(event)
}

// SendDeviceReport sends local device snapshot to panel via WS.
func (w *WSClient) SendDeviceReport(devices map[int][]string) {
	w.SendDeviceReportForNode(0, devices)
}

// SendDeviceReportForNode sends a device report tagged with a specific node_id.
// nodeID == 0 omits the field (machine-level message).
func (w *WSClient) SendDeviceReportForNode(nodeID int, devices map[int][]string) {
	if !w.connected.Load() {
		return
	}

	var payload interface{}
	if nodeID > 0 {
		payload = map[string]interface{}{"node_id": nodeID, "devices": devices}
	} else {
		payload = devices
	}

	d, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := wsMessage{
		Event:     WSEventReportDevices,
		Data:      d,
		Timestamp: time.Now().Unix(),
	}

	select {
	case w.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping device report")
	}
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, _ := mapstructure.NewDecoder(config)
	return decoder.Decode(input)
}

// SendNodeStatus sends a node.status event with the given node_id (machine mode).
func (w *WSClient) SendNodeStatus(nodeID int, stats map[string]interface{}) {
	if !w.connected.Load() || stats == nil {
		return
	}
	if nodeID > 0 {
		stats["node_id"] = nodeID
	}
	data, _ := json.Marshal(stats)
	msg := wsMessage{
		Event:     WSEventNodeStatus,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
	select {
	case w.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping node status")
	}
}

// SendMachineStatus sends a machine.status event (machine load + version + kernel aggregate).
func (w *WSClient) SendMachineStatus(stats map[string]interface{}) {
	if !w.connected.Load() || stats == nil {
		return
	}
	data, err := json.Marshal(stats)
	if err != nil {
		return
	}
	msg := wsMessage{
		Event:     WSEventMachineStatus,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
	select {
	case w.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping machine status")
	}
}

// SendRaw sends a raw message to the panel via WebSocket.
func (w *WSClient) SendRaw(event string, data json.RawMessage) {
	if !w.connected.Load() {
		return
	}

	msg := wsMessage{
		Event:     event,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}

	select {
	case w.writeCh <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping raw message", "event", event)
	}
}

// SendOpAck reports the outcome of a remote ops request (upgrade/restart)
// back to the panel. op ∈ "upgrade" / "restart" / "kernel.*", status ∈ "ok" / "failed",
// detail carries a short reason string for failed.
func (w *WSClient) SendOpAck(op string, status string, detail string) {
	if !w.connected.Load() {
		nlog.Core().Warn("SendOpAck skipped: ws not connected", "op", op, "status", status)
		return
	}
	if w.writeCh == nil {
		nlog.Core().Warn("SendOpAck skipped: writeCh is nil", "op", op)
		return
	}
	payload, err := json.Marshal(map[string]any{
		"op":     op,
		"status": status,
		"detail": detail,
		"ts":     time.Now().Unix(),
	})
	if err != nil {
		return
	}
	msg := wsMessage{
		Event:     "op.ack",
		Data:      payload,
		Timestamp: time.Now().Unix(),
	}
	select {
	case w.writeCh <- msg:
		nlog.Core().Info("op.ack enqueued", "op", op, "status", status, "detail", detail)
	default:
		nlog.Core().Warn("ws write channel full, skipping op ack", "op", op)
	}
}
