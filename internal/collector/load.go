package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// parseLoadAvg reads the three run-queue averages from /proc/loadavg. The
// trailing scheduler fields (running/total, last pid) are not stored: they are
// pid-adjacent and add no diagnostic value to a fleet chart.
func parseLoadAvg(r io.Reader) ([3]float64, error) {
	var out [3]float64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	if !sc.Scan() {
		return out, fmt.Errorf("collector: empty loadavg")
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 3 {
		return out, fmt.Errorf("collector: loadavg has %d fields", len(fields))
	}
	for i := range 3 {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return out, fmt.Errorf("collector: loadavg window %d: %w", i, err)
		}
		if v < 0 {
			return out, fmt.Errorf("collector: loadavg window %d is negative", i)
		}
		out[i] = v
	}
	return out, nil
}

func loadMetrics(load [3]float64) []protocol.Metric {
	windows := []string{"1", "5", "15"}
	out := make([]protocol.Metric, 0, 3)
	for i, window := range windows {
		out = append(out, metric("load.avg", "count", map[string]string{"window": window}, load[i], true))
	}
	return out
}

func unavailableLoad() []protocol.Metric {
	out := make([]protocol.Metric, 0, 3)
	for _, window := range []string{"1", "5", "15"} {
		out = append(out, metric("load.avg", "count", map[string]string{"window": window}, 0, false))
	}
	return out
}
