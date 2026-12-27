package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// parseMemoryCurrent reads a cgroup v2 memory.current file (bytes, no unit).
func parseMemoryCurrent(r io.Reader) (uint64, error) {
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		return 0, fmt.Errorf("collector: empty memory.current")
	}
	value, err := strconv.ParseUint(strings.TrimSpace(sc.Text()), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("collector: memory.current: %w", err)
	}
	return value, nil
}

// parseCgroupCPUStat reads a cgroup v2 cpu.stat file and returns cumulative CPU
// seconds from usage_usec. This is the agent's own cgroup only: monitoring
// other containers' cgroups would need a privileged view, which Helios does
// not take.
func parseCgroupCPUStat(r io.Reader) (float64, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok || key != "usage_usec" {
			continue
		}
		micros, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("collector: cpu.stat usage_usec: %w", err)
		}
		return float64(micros) / 1e6, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("collector: cpu.stat has no usage_usec")
}

func cgroupMetrics(memoryBytes *uint64, cpuSeconds *float64) []protocol.Metric {
	dims := map[string]string{"scope": "self"}
	out := make([]protocol.Metric, 0, 2)
	if memoryBytes != nil {
		out = append(out, metric("cgroup.mem", "bytes", dims, float64(*memoryBytes), true))
	} else {
		out = append(out, metric("cgroup.mem", "bytes", dims, 0, false))
	}
	if cpuSeconds != nil {
		out = append(out, metric("cgroup.cpu", "seconds", dims, *cpuSeconds, true))
	} else {
		out = append(out, metric("cgroup.cpu", "seconds", dims, 0, false))
	}
	return out
}
