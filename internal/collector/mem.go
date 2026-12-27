package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

type memInfo struct {
	total, available, free, buffers, cached, sreclaimable uint64
	swapTotal, swapFree                                   uint64
}

// parseMemInfo reads the fields Helios uses. Values are converted from the
// kernel's kB to bytes; an unreadable source is signalled by the caller.
func parseMemInfo(r io.Reader) (memInfo, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	var m memInfo
	seen := map[string]bool{}
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		bytes := value * 1024
		switch key {
		case "MemTotal":
			m.total = bytes
			seen[key] = true
		case "MemAvailable":
			m.available = bytes
			seen[key] = true
		case "MemFree":
			m.free = bytes
		case "Buffers":
			m.buffers = bytes
		case "Cached":
			m.cached = bytes
		case "SReclaimable":
			m.sreclaimable = bytes
		case "SwapTotal":
			m.swapTotal = bytes
			seen[key] = true
		case "SwapFree":
			m.swapFree = bytes
		}
	}
	if err := sc.Err(); err != nil {
		return memInfo{}, err
	}
	if !seen["MemTotal"] || !seen["MemAvailable"] {
		return memInfo{}, fmt.Errorf("collector: meminfo lacks MemTotal or MemAvailable")
	}
	return m, nil
}

// memMetrics reports the complete memory surface under mem.bytes, and repeats
// the three original mem.used series so existing charts and older agents keep
// a continuous history. Swapping not configured is unavailable, not zero: a
// host without swap has no swap usage to plot.
func memMetrics(m memInfo) []protocol.Metric {
	dims := func(measure string) map[string]string { return map[string]string{"measure": measure} }
	cache := m.buffers + m.cached + m.sreclaimable
	used := uint64(0)
	if m.total > m.available {
		used = m.total - m.available
	}
	out := []protocol.Metric{
		metric("mem.bytes", "bytes", dims("total"), float64(m.total), true),
		metric("mem.bytes", "bytes", dims("available"), float64(m.available), true),
		metric("mem.bytes", "bytes", dims("free"), float64(m.free), true),
		metric("mem.bytes", "bytes", dims("used"), float64(used), true),
		metric("mem.bytes", "bytes", dims("cache"), float64(cache), true),
		metric("mem.bytes", "bytes", dims("buffers"), float64(m.buffers), true),
		metric("mem.used", "bytes", dims("used"), float64(used), true),
		metric("mem.used", "bytes", dims("cache"), float64(cache), true),
	}
	if m.swapTotal > 0 {
		swapUsed := uint64(0)
		if m.swapTotal > m.swapFree {
			swapUsed = m.swapTotal - m.swapFree
		}
		out = append(out,
			metric("mem.bytes", "bytes", dims("swap_total"), float64(m.swapTotal), true),
			metric("mem.bytes", "bytes", dims("swap_free"), float64(m.swapFree), true),
			metric("mem.bytes", "bytes", dims("swap_used"), float64(swapUsed), true),
			metric("mem.used", "bytes", dims("swap_used"), float64(swapUsed), true),
		)
	} else {
		out = append(out,
			metric("mem.bytes", "bytes", dims("swap_total"), 0, false),
			metric("mem.bytes", "bytes", dims("swap_free"), 0, false),
			metric("mem.bytes", "bytes", dims("swap_used"), 0, false),
			metric("mem.used", "bytes", dims("swap_used"), 0, false),
		)
	}
	return out
}

func unavailableMem() []protocol.Metric {
	measures := []string{"total", "available", "free", "used", "cache", "buffers",
		"swap_total", "swap_free", "swap_used"}
	out := make([]protocol.Metric, 0, len(measures)+3)
	for _, measure := range measures {
		out = append(out, metric("mem.bytes", "bytes", map[string]string{"measure": measure}, 0, false))
	}
	for _, measure := range []string{"used", "cache", "swap_used"} {
		out = append(out, metric("mem.used", "bytes", map[string]string{"measure": measure}, 0, false))
	}
	return out
}
