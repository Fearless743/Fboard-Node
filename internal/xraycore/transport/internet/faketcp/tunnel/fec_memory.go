package tunnel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	fecMemFreshAge  = 30 * time.Minute
	fecMemMediumAge = 24 * time.Hour
	fecMemMaxAge    = 7 * 24 * time.Hour
	// Cap cold-start seeded FEC so a transient past spike (e.g. 95%) never blasts
	// 1.95x wire overhead from packet #1 and triggers instant queue-bloat collapse.
	// Live auto-fec can still climb to 95% if sustained loss proves it necessary.
	fecMemMaxInitPct = 60
)

// NodeFECMemory persists the last observed steady-state downlink (server->client)
// and uplink (client->server) FEC percentages and optional downlink loss percentage
// for a remote server endpoint.
type NodeFECMemory struct {
	DownFECPct int   `json:"down_fec_pct"`
	UpFECPct   int   `json:"up_fec_pct"`
	LossPct    *int  `json:"loss_pct,omitempty"`
	DownBWMbps int   `json:"down_bw_mbps,omitempty"`
	MinRTTMs   int   `json:"min_rtt_ms,omitempty"`
	UpdatedAt  int64 `json:"updated_at"`
}

// FECMemoryStore stores per-node FEC memory on disk using atomic temp-file renames.
type FECMemoryStore struct {
	mu    sync.Mutex
	path  string
	nodes map[string]NodeFECMemory
	dirty bool
}

var (
	sharedFECMemMu     sync.Mutex
	sharedFECMemStores = make(map[string]*FECMemoryStore)
)

// DefaultFECMemoryPath returns the default cross-platform persistent file path
// for client-side per-node FEC memory. Under Linux systemd services running as
// root without $HOME/$XDG_CACHE_HOME, uses /var/lib/kcp-over-tcp/fec-memory.json
// so learned memory survives reboots.
func DefaultFECMemoryPath() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "kcp-over-tcp", "fec-memory.json")
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/var/lib/kcp-over-tcp/fec-memory.json"
	}
	return filepath.Join(os.TempDir(), "kcp-over-tcp-fec-memory.json")
}

// SharedFECMemoryStore returns a process-wide shared FECMemoryStore for path so
// multi-endpoint clients safely share one JSON file without clobbering writes.
// Passing "none" or "off" disables persistence and returns nil.
func SharedFECMemoryStore(path string) *FECMemoryStore {
	trimmed := strings.TrimSpace(path)
	if strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "off") || strings.EqualFold(trimmed, "false") {
		return nil
	}
	if trimmed == "" {
		trimmed = DefaultFECMemoryPath()
	}
	clean := filepath.Clean(trimmed)
	sharedFECMemMu.Lock()
	defer sharedFECMemMu.Unlock()
	if st, ok := sharedFECMemStores[clean]; ok {
		return st
	}
	st := OpenFECMemoryStore(clean)
	sharedFECMemStores[clean] = st
	return st
}

// OpenFECMemoryStore loads an existing FEC memory JSON file or initializes an
// empty store if the file does not exist or cannot be parsed.
func OpenFECMemoryStore(path string) *FECMemoryStore {
	st := &FECMemoryStore{
		path:  path,
		nodes: make(map[string]NodeFECMemory),
	}
	if path == "" {
		return st
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return st
	}
	var parsed map[string]NodeFECMemory
	if err := json.Unmarshal(data, &parsed); err == nil && parsed != nil {
		st.nodes = parsed
	}
	return st
}

func decayFECMemoryPct(pct int, age time.Duration, maxPct int) int {
	if pct < 0 {
		pct = 0
	}
	switch {
	case age <= fecMemFreshAge:
		// Recent sample: trust directly (skip warmup on proven clean or lossy links).
	case age <= fecMemMediumAge:
		// Older sample (30m..24h): add gentle cushion on low values to protect against
		// peak-hour loss transitions while keeping high-loss memories intact.
		capFloor := 20
		if pct > capFloor {
			capFloor = pct
		}
		if pct+10 < capFloor {
			pct += 10
		} else {
			pct = capFloor
		}
	default:
		// Stale sample (24h..7d): add wider cushion up to 25%.
		capFloor := 25
		if pct > capFloor {
			capFloor = pct
		}
		if pct+15 < capFloor {
			pct += 15
		} else {
			pct = capFloor
		}
	}
	if maxPct > 0 && pct > maxPct {
		pct = maxPct
	}
	return pct
}

// ResolveInitial returns the time-decayed initial (downPct, upPct) FEC recommendation
// for serverAddr, or hasMem=false if no valid non-expired entry exists.
func (s *FECMemoryStore) ResolveInitial(serverAddr string, now time.Time, maxPct int) (downPct, upPct int, hasMem bool) {
	if s == nil || serverAddr == "" {
		return 0, 0, false
	}
	s.mu.Lock()
	entry, ok := s.nodes[serverAddr]
	s.mu.Unlock()
	if !ok || entry.UpdatedAt <= 0 {
		return 0, 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age > fecMemMaxAge {
		return 0, 0, false
	}
	if maxPct <= 0 || maxPct > fecMemMaxInitPct {
		maxPct = fecMemMaxInitPct
	}
	return decayFECMemoryPct(entry.DownFECPct, age, maxPct),
		decayFECMemoryPct(entry.UpFECPct, age, maxPct),
		true
}

// Update records observed steady-state downlink and/or uplink FEC percentages for serverAddr.
func (s *FECMemoryStore) Update(serverAddr string, downPct, upPct int, hasDown, hasUp bool, now time.Time) {
	if s == nil || serverAddr == "" || (!hasDown && !hasUp) {
		return
	}
	clamp := func(v int) int {
		if v < 0 {
			return 0
		}
		if v > extMaxFECPct {
			return extMaxFECPct
		}
		return v
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.nodes[serverAddr]
	next := prev
	if hasDown {
		next.DownFECPct = clamp(downPct)
	}
	if hasUp {
		next.UpFECPct = clamp(upPct)
	}
	nowUnix := now.Unix()
	changed := !exists || next.DownFECPct != prev.DownFECPct || next.UpFECPct != prev.UpFECPct
	staleTs := !exists || nowUnix-prev.UpdatedAt >= 300
	if changed || staleTs {
		next.UpdatedAt = nowUnix
		s.nodes[serverAddr] = next
		s.dirty = true
	}
}

// ResolveInitialLoss returns a recently remembered pre-FEC downlink loss ratio
// (only for fresh entries <= fecMemFreshAge so stale peak-hour loss never mis-stripes).
func (s *FECMemoryStore) ResolveInitialLoss(serverAddr string, now time.Time) (float64, bool) {
	if s == nil || serverAddr == "" {
		return 0, false
	}
	s.mu.Lock()
	entry, ok := s.nodes[serverAddr]
	s.mu.Unlock()
	if !ok || entry.UpdatedAt <= 0 || entry.LossPct == nil {
		return 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age > fecMemFreshAge {
		return 0, false
	}
	pct := *entry.LossPct
	if pct < 0 {
		pct = 0
	}
	if pct > 80 {
		pct = 80
	}
	return float64(pct) / 100.0, true
}

// UpdateLoss records an observed pre-FEC downlink loss percentage (0..100) for serverAddr.
func (s *FECMemoryStore) UpdateLoss(serverAddr string, lossPct int, now time.Time) {
	if s == nil || serverAddr == "" {
		return
	}
	if lossPct < 0 {
		lossPct = 0
	}
	if lossPct > 100 {
		lossPct = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.nodes[serverAddr]
	next := prev
	val := lossPct
	changed := !exists || prev.LossPct == nil || *prev.LossPct != val
	nowUnix := now.Unix()
	staleTs := !exists || nowUnix-prev.UpdatedAt >= 300
	if changed || staleTs {
		next.LossPct = &val
		next.UpdatedAt = nowUnix
		s.nodes[serverAddr] = next
		s.dirty = true
	}
}

// UpdatePathResume records observed downlink bandwidth (Mbps) and minimum RTT (ms)
// for Careful Resume on subsequent connections.
func (s *FECMemoryStore) UpdatePathResume(serverAddr string, downBWMbps, minRTTMs int, now time.Time) {
	if s == nil || serverAddr == "" || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	if downBWMbps > 10000 {
		downBWMbps = 10000
	}
	if minRTTMs > 5000 {
		minRTTMs = 5000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.nodes[serverAddr]
	// Avoid persisting a transient heavy-loss stall as the node's remembered capacity.
	if exists && prev.LossPct != nil && *prev.LossPct >= 50 && downBWMbps < 30 {
		return
	}
	next := prev
	changed := !exists || prev.DownBWMbps != downBWMbps || prev.MinRTTMs != minRTTMs
	nowUnix := now.Unix()
	staleTs := !exists || nowUnix-prev.UpdatedAt >= 300
	if changed || staleTs {
		next.DownBWMbps = downBWMbps
		next.MinRTTMs = minRTTMs
		next.UpdatedAt = nowUnix
		s.nodes[serverAddr] = next
		s.dirty = true
	}
}

// ResolveResume returns cached (downBWMbps, minRTTMs) if fresh (<= fecMemFreshAge).
func (s *FECMemoryStore) ResolveResume(serverAddr string, now time.Time) (downBWMbps, minRTTMs int, ok bool) {
	if s == nil || serverAddr == "" {
		return 0, 0, false
	}
	s.mu.Lock()
	entry, exists := s.nodes[serverAddr]
	s.mu.Unlock()
	if !exists || entry.UpdatedAt <= 0 || entry.DownBWMbps < 10 || entry.MinRTTMs <= 0 {
		return 0, 0, false
	}
	age := now.Sub(time.Unix(entry.UpdatedAt, 0))
	if age < 0 {
		age = 0
	}
	if age > fecMemFreshAge {
		return 0, 0, false
	}
	return entry.DownBWMbps, entry.MinRTTMs, true
}

// Save atomically persists dirty memory entries to disk.
func (s *FECMemoryStore) Save() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	snapshot := make(map[string]NodeFECMemory, len(s.nodes))
	for k, v := range s.nodes {
		snapshot[k] = v
	}
	s.dirty = false
	s.mu.Unlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fec-memory-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
