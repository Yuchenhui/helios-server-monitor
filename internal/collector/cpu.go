package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

type cpuTimes struct {
	user, nice, system, idle, iowait, irq, softirq, steal uint64
}

func (c cpuTimes) total() uint64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

var cpuModes = []string{"total", "user", "system", "iowait", "idle", "steal"}

func parseCPUStat(r io.Reader) (cpuTimes, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			return cpuTimes{}, fmt.Errorf("collector: short cpu line: %q", line)
		}
		var vals [8]uint64
		for i := 0; i < 8 && i+1 < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("collector: cpu field %d: %w", i, err)
			}
			vals[i] = v
		}
		return cpuTimes{
			user:    vals[0],
			nice:    vals[1],
			system:  vals[2],
			idle:    vals[3],
			iowait:  vals[4],
			irq:     vals[5],
			softirq: vals[6],
			steal:   vals[7],
		}, nil
	}
	if err := sc.Err(); err != nil {
		return cpuTimes{}, err
	}
	return cpuTimes{}, fmt.Errorf("collector: no aggregate cpu line")
}

// cpuMetrics converts two counter reads into percentages. Percentages of the
// elapsed window are clamped to [0, 100] so a kernel counter oddity cannot
// produce an impossible chart. A zero or negative window is unavailable.
func cpuMetrics(prev, cur cpuTimes, elapsed float64) []protocol.Metric {
	dims := func(mode string) map[string]string { return map[string]string{"mode": mode} }
	unavailable := func() []protocol.Metric {
		out := make([]protocol.Metric, 0, len(cpuModes))
		for _, mode := range cpuModes {
			out = append(out, metric("cpu.pct", "pct", dims(mode), 0, false))
		}
		return out
	}
	if elapsed <= 0 {
		return unavailable()
	}
	curTotal, prevTotal := cur.total(), prev.total()
	if curTotal <= prevTotal {
		return unavailable()
	}
	total := float64(curTotal - prevTotal)
	pct := func(delta uint64) float64 {
		v := float64(delta) / total * 100
		if v < 0 {
			return 0
		}
		if v > 100 {
			return 100
		}
		return v
	}
	delta := func(get func(cpuTimes) uint64) uint64 {
		from, to := get(prev), get(cur)
		if to < from {
			return 0
		}
		return to - from
	}
	busy := float64(curTotal-prevTotal) - float64(delta(func(c cpuTimes) uint64 { return c.idle })) -
		float64(delta(func(c cpuTimes) uint64 { return c.iowait }))
	busyPct := busy / total * 100
	if busyPct < 0 {
		busyPct = 0
	}
	if busyPct > 100 {
		busyPct = 100
	}
	return []protocol.Metric{
		metric("cpu.pct", "pct", dims("total"), busyPct, true),
		metric("cpu.pct", "pct", dims("user"), pct(delta(func(c cpuTimes) uint64 { return c.user + c.nice })), true),
		metric("cpu.pct", "pct", dims("system"), pct(delta(func(c cpuTimes) uint64 { return c.system + c.irq + c.softirq })), true),
		metric("cpu.pct", "pct", dims("iowait"), pct(delta(func(c cpuTimes) uint64 { return c.iowait })), true),
		metric("cpu.pct", "pct", dims("idle"), pct(delta(func(c cpuTimes) uint64 { return c.idle })), true),
		// Steal is time the hypervisor took away; it is part of the total, so
		// on a contended guest total stays at 100 while idle drops.
		metric("cpu.pct", "pct", dims("steal"), pct(delta(func(c cpuTimes) uint64 { return c.steal })), true),
	}
}

func unavailableCPU() []protocol.Metric {
	out := make([]protocol.Metric, 0, len(cpuModes))
	for _, mode := range cpuModes {
		out = append(out, metric("cpu.pct", "pct", map[string]string{"mode": mode}, 0, false))
	}
	return out
}

func metric(name, unit string, dims map[string]string, value float64, available bool) protocol.Metric {
	return protocol.Metric{Name: name, Unit: unit, Dims: dims, Value: value, Available: available}
}
