package xray

import (
	"testing"

	"github.com/fearless743/fboard-node/internal/config"
)

func TestDecideReloadOverlap(t *testing.T) {
	const mib = uint64(1 << 20)

	cases := []struct {
		name      string
		mode      string
		rss       uint64
		available uint64
		memOK     bool
		want      bool
	}{
		{
			name:      "serial forces close-first",
			mode:      config.ReloadModeSerial,
			rss:       10 * mib,
			available: 1000 * mib,
			memOK:     true,
			want:      false,
		},
		{
			name:      "overlap forces overlap even when tight",
			mode:      config.ReloadModeOverlap,
			rss:       800 * mib,
			available: 10 * mib,
			memOK:     true,
			want:      true,
		},
		{
			name:      "auto overlaps with plenty of headroom",
			mode:      config.ReloadModeAuto,
			rss:       100 * mib,
			available: 400 * mib,
			memOK:     true,
			want:      true,
		},
		{
			name:      "auto serializes when available below rss",
			mode:      config.ReloadModeAuto,
			rss:       800 * mib,
			available: 100 * mib,
			memOK:     true,
			want:      false,
		},
		{
			name:      "auto serializes when headroom below minimum",
			mode:      config.ReloadModeAuto,
			rss:       8 * mib,
			available: 32 * mib,
			memOK:     true,
			want:      false,
		},
		{
			name:  "auto serializes when memory probe failed",
			mode:  config.ReloadModeAuto,
			memOK: false,
			want:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := decideReloadOverlap(tc.mode, tc.rss, tc.available, tc.memOK)
			if got != tc.want {
				t.Fatalf("decideReloadOverlap() = %v (reason %q), want %v", got, reason, tc.want)
			}
			if !got && reason == "" {
				t.Fatal("serial decision should include a reason")
			}
		})
	}
}

func TestNewAppliesReloadConfigDefaultsAndOverrides(t *testing.T) {
	x := New(config.KernelConfig{})
	if x.reloadMode != config.ReloadModeAuto {
		t.Fatalf("default reloadMode = %q, want %q", x.reloadMode, config.ReloadModeAuto)
	}
	if x.reloadDrainTimeout != config.DefaultReloadDrainTimeout {
		t.Fatalf("default reloadDrainTimeout = %v, want %v", x.reloadDrainTimeout, config.DefaultReloadDrainTimeout)
	}

	x = New(config.KernelConfig{
		ReloadMode:         "serial",
		ReloadDrainTimeout: "5s",
	})
	if x.reloadMode != config.ReloadModeSerial {
		t.Fatalf("reloadMode = %q, want serial", x.reloadMode)
	}
	if x.reloadDrainTimeout.String() != "5s" {
		t.Fatalf("reloadDrainTimeout = %v, want 5s", x.reloadDrainTimeout)
	}

	x = New(config.KernelConfig{ReloadMode: "bogus", ReloadDrainTimeout: "bad"})
	if x.reloadMode != config.ReloadModeAuto {
		t.Fatalf("invalid reloadMode should fall back to auto, got %q", x.reloadMode)
	}
	if x.reloadDrainTimeout != config.DefaultReloadDrainTimeout {
		t.Fatalf("invalid drain timeout should fall back to default, got %v", x.reloadDrainTimeout)
	}
}
