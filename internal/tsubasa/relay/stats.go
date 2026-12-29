// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"sync/atomic"
)

// peerTraffic holds cumulative application bytes for one peer key name.
type peerTraffic struct {
	up, down atomic.Uint64
}

// Traffic is a snapshot of one peer's application byte counters.
type Traffic struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

func (s *Server) addTraffic(name string, up, down uint64) {
	if up == 0 && down == 0 {
		return
	}
	v, _ := s.traffic.LoadOrStore(name, &peerTraffic{})
	c := v.(*peerTraffic)
	if up > 0 {
		c.up.Add(up)
	}
	if down > 0 {
		c.down.Add(down)
	}
}

// Traffic returns cumulative application bytes received from and sent to each
// peer session key, keyed by peer name ("" for the shared PSK). Counters live
// as long as the Server and are not reset.
func (s *Server) Traffic() map[string]Traffic {
	out := make(map[string]Traffic)
	s.traffic.Range(func(k, v any) bool {
		c := v.(*peerTraffic)
		out[k.(string)] = Traffic{Up: c.up.Load(), Down: c.down.Load()}
		return true
	})
	return out
}

// Online returns the number of live sessions per peer key name.
func (s *Server) Online() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int)
	for _, ss := range s.sessions {
		if ss == nil {
			continue
		}
		select {
		case <-ss.done:
			continue
		default:
		}
		name := ""
		if ss.key != nil {
			name = ss.key.name
		}
		out[name]++
	}
	return out
}

// PeerAddresses returns the current outer peer IP addresses per key name.
func (s *Server) PeerAddresses() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string][]string)
	seen := make(map[string]map[string]struct{})
	for _, ss := range s.sessions {
		if ss == nil {
			continue
		}
		select {
		case <-ss.done:
			continue
		default:
		}
		peer, _ := ss.snapshot()
		if peer == nil || peer.IP == nil {
			continue
		}
		name := ""
		if ss.key != nil {
			name = ss.key.name
		}
		ip := peer.IP.String()
		m := seen[name]
		if m == nil {
			m = make(map[string]struct{})
			seen[name] = m
		}
		if _, ok := m[ip]; ok {
			continue
		}
		m[ip] = struct{}{}
		out[name] = append(out[name], ip)
	}
	return out
}
