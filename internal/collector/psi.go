package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// psiResource is one /proc/pressure file. cpu only publishes "some"; memory
// and io publish both scopes.
type psiSample struct {
	avg   map[int]float64 // window seconds -> percentage
	scope string
}

var psiResources = []string{"cpu", "memory", "io"}
var psiWindows = []int{10, 60, 300}

// parsePSI reads one pressure file, e.g.
//
//	some avg10=0.12 avg60=0.05 avg300=0.01 total=1234
//	full avg10=0.00 avg60=0.00 avg300=0.00 total=0
//
// Only the averaged percentages are kept; the total stall counter is
// cumulative and would need its own reset handling for no extra insight here.
func parsePSI(r io.Reader) ([]psiSample, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	out := make([]psiSample, 0, 2)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		scope := fields[0]
		if scope != "some" && scope != "full" {
			continue
		}
		sample := psiSample{avg: map[int]float64{}, scope: scope}
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok || !strings.HasPrefix(key, "avg") {
				continue
			}
			window, err := strconv.Atoi(strings.TrimPrefix(key, "avg"))
			if err != nil {
				continue
			}
			parsed, err := strconv.ParseFloat(value, 64)
			if err != nil || parsed < 0 {
				return nil, fmt.Errorf("collector: psi %s %s: invalid value %q", scope, key, value)
			}
			sample.avg[window] = parsed
		}
		if len(sample.avg) == 0 {
			continue
		}
		out = append(out, sample)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("collector: pressure file has no samples")
	}
	return out, nil
}

// psiMetrics flattens one resource's samples into the metric set. A scope the
// kernel does not publish (cpu has no "full") is simply absent, not zero.
func psiMetrics(resource string, samples []psiSample) []protocol.Metric {
	out := make([]protocol.Metric, 0, len(samples)*len(psiWindows))
	for _, sample := range samples {
		for _, window := range psiWindows {
			value, ok := sample.avg[window]
			if !ok {
				continue
			}
			out = append(out, metric("psi.avg", "pct", map[string]string{
				"resource": resource,
				"scope":    sample.scope,
				"window":   strconv.Itoa(window),
			}, value, true))
		}
	}
	return out
}

func unavailablePSI(resource string, scopes []string) []protocol.Metric {
	out := make([]protocol.Metric, 0, len(scopes)*len(psiWindows))
	for _, scope := range scopes {
		for _, window := range psiWindows {
			out = append(out, metric("psi.avg", "pct", map[string]string{
				"resource": resource,
				"scope":    scope,
				"window":   strconv.Itoa(window),
			}, 0, false))
		}
	}
	return out
}

func psiScopes(resource string) []string {
	if resource == "cpu" {
		return []string{"some"}
	}
	return []string{"some", "full"}
}
