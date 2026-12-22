package tunnel

import (
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
)

const maxSafeKCPWindow = 32768

func resolvedKCPNoDelay(cfg config.KCPConfig) (nodelay, interval, resend, nc int) {
	fecEnabled := cfg.DataShards > 0 && cfg.ParityShards > 0

	switch cfg.Mode {
	case "normal":
		nodelay, interval, resend, nc = 0, 40, 2, 1
	case "fast":
		nodelay, interval, resend, nc = 0, 30, 2, 1
	case "fast3":
		nodelay, interval, resend, nc = 1, 10, 2, 1
	case "brutal":
		// Brutal mode: crisp 10ms tick, no TCP-style cwnd halving (pacing is handled
		// smoothly at the wire layer by PacedPacketConn), and FEC-aware resend threshold
		// (resend=3 when FEC is active so parity shards recover loss before premature fast-resend).
		nodelay, interval, nc = 1, 10, 1
		if fecEnabled {
			resend = 3
		} else {
			resend = 2
		}
	default: // fast2
		nodelay, interval, resend, nc = 1, 20, 2, 1
	}

	if cfg.NoDelay != nil {
		nodelay = *cfg.NoDelay
	}
	if cfg.Interval > 0 {
		interval = cfg.Interval
	}
	if cfg.Resend != nil {
		resend = *cfg.Resend
	}
	if cfg.NC != nil {
		nc = *cfg.NC
	}
	return nodelay, interval, resend, nc
}

// ApplyKCPConfig applies preset nodelay parameters, optional fine-grained overrides,
// Brutal admission pacing, MTU, and window sizes to a KCP session.
func ApplyKCPConfig(sess *kcp.UDPSession, cfg config.KCPConfig) {
	nodelay, interval, resend, nc := resolvedKCPNoDelay(cfg)
	sess.SetNoDelay(nodelay, interval, resend, nc)
	if cfg.Mode == "brutal" {
		sess.SetMinRTOMarginPct(100)
		sess.SetFastAckMaxStep(1)
	}

	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	// In brutal mode with auto_tune enabled, start with immediate ACKs for snappy
	// interactive web/TLS latency; PacedPacketConn dynamically coalesces ACKs under
	// sustained bulk load (>=512 KB/s) to preserve reverse-path PPS savings.
	ackNoDelay := cfg.Mode != "brutal" || cfg.AutoTuneEnabled()
	if cfg.ACKNoDelay != nil {
		ackNoDelay = *cfg.ACKNoDelay
	}
	sess.SetACKNoDelay(ackNoDelay)

	if cfg.MTU > 0 {
		sess.SetMtu(cfg.MTU)
	}
	if cfg.SndWnd > 0 && cfg.RcvWnd > 0 {
		sndWnd := cfg.SndWnd
		rcvWnd := cfg.RcvWnd
		if sndWnd > maxSafeKCPWindow {
			sndWnd = maxSafeKCPWindow
		}
		if rcvWnd > maxSafeKCPWindow {
			rcvWnd = maxSafeKCPWindow
		}
		if cfg.Mode == "brutal" && cfg.AutoTuneEnabled() {
			if sndWnd > 128 {
				sndWnd = 128
			}
			if rcvWnd < 8192 {
				rcvWnd = 8192
			}
			if rcvWnd > maxSafeKCPWindow {
				rcvWnd = maxSafeKCPWindow
			}
		}
		sess.SetWindowSize(sndWnd, rcvWnd)
	}

	// Apply a bounded admission bucket (<=512 KiB burst) instead of sess.SetRateLimit's
	// 1-second burst capacity so kcp-go's async sender.queue (devBacklog=2048) never
	// overflows or induces multi-10ms queueing RTOs.
	if cfg.BandwidthMbps > 0 {
		targetBps := float64(cfg.BandwidthMbps) * 1_000_000.0 / 8.0
		sess.SetBucket(makeKCPBucket(targetBps/1.12, false))
		sess.SetSenderQueueCap(senderQueueCapForWire(targetBps))
	}
}

// NewSmuxConfig returns the high-BDP smux v2 configuration used by both client and server.
func NewSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 30 * time.Second
	cfg.MaxFrameSize = 65535
	cfg.MaxReceiveBuffer = 24 * 1024 * 1024
	cfg.MaxStreamBuffer = 12 * 1024 * 1024
	return cfg
}
