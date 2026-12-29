package xray

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/fearless743/fboard-node/internal/config"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
)

// minReloadHeadroom is the minimum free memory we want to keep before letting
// a second xray instance coexist with the old one during a full reload.
const minReloadHeadroom = 64 << 20 // 64 MiB

// shouldOverlapReload reports whether the old xray instance may stay alive
// while the new one is built and started. In "auto" mode overlapping is only
// allowed when the host/cgroup has enough free memory to hold another
// instance; otherwise the old one is closed first to avoid 2x RSS peaks.
func (x *Xray) shouldOverlapReload() (bool, string) {
	rss, available, ok := readProcessMemory()
	return decideReloadOverlap(x.reloadMode, rss, available, ok)
}

// decideReloadOverlap is the pure decision logic behind shouldOverlapReload.
// It returns true when overlap is allowed and a human-readable reason when
// serial (close-before-start) was chosen.
func decideReloadOverlap(mode string, rss, available uint64, memOK bool) (bool, string) {
	switch mode {
	case config.ReloadModeSerial:
		return false, "reload_mode=serial"
	case config.ReloadModeOverlap:
		return true, ""
	default: // auto
		if !memOK {
			return false, "memory headroom unavailable; using serial reload for safety"
		}
		need := rss
		if need < minReloadHeadroom {
			need = minReloadHeadroom
		}
		if available < need {
			return false, fmt.Sprintf("available=%dMiB < required=%dMiB (rss=%dMiB)",
				available>>20, need>>20, rss>>20)
		}
		return true, ""
	}
}

// readProcessMemory returns the current process RSS and the effective free
// memory (host available capped by the cgroup limit when one exists).
func readProcessMemory() (rss, available uint64, ok bool) {
	vm, err := mem.VirtualMemory()
	if err != nil || vm == nil || vm.Total == 0 {
		return 0, 0, false
	}
	available = vm.Available
	if cgAvail, hasLimit := cgroupMemoryAvailable(); hasLimit && cgAvail < available {
		available = cgAvail
	}

	rss = readProcSelfRSS()
	if rss == 0 {
		if p, err := process.NewProcess(int32(os.Getpid())); err == nil {
			if mi, err := p.MemoryInfo(); err == nil && mi != nil {
				rss = mi.RSS
			}
		}
	}
	if rss == 0 {
		return 0, available, false
	}
	return rss, available, true
}

// readProcSelfRSS reads RSS from /proc/self/statm (Linux). Returns 0 on
// platforms where the file is unavailable.
func readProcSelfRSS() uint64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize())
}

// cgroupMemoryAvailable returns the remaining memory under the cgroup limit.
// It supports cgroup v2 and v1 and returns hasLimit=false when no finite
// limit is found (or on non-Linux systems where the files do not exist).
func cgroupMemoryAvailable() (uint64, bool) {
	// cgroup v2
	if limit, ok := readCgroupUint("/sys/fs/cgroup/memory.max"); ok && limit > 0 && limit < 1<<60 {
		if current, ok := readCgroupUint("/sys/fs/cgroup/memory.current"); ok {
			if current >= limit {
				return 0, true
			}
			return limit - current, true
		}
	}
	// cgroup v1
	if limit, ok := readCgroupUint("/sys/fs/cgroup/memory/memory.limit_in_bytes"); ok && limit > 0 && limit < 1<<60 {
		if current, ok := readCgroupUint("/sys/fs/cgroup/memory/memory.usage_in_bytes"); ok {
			if current >= limit {
				return 0, true
			}
			return limit - current, true
		}
	}
	return 0, false
}

func readCgroupUint(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
