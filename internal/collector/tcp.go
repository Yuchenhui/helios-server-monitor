package collector

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// tcpCounters are the cumulative /proc/net/snmp counters Helios keeps. The
// retransmit ratio is derived from two reads because a single read has no
// denominator that means anything.
type tcpCounters struct {
	retransSegs uint64
	outSegs     uint64
}

// parseTCPSnmp reads the Tcp: header and value lines. Column positions are
// discovered from the header so a kernel adding a column cannot shift the
// meaning of a stored metric.
func parseTCPSnmp(r io.Reader) (tcpCounters, error) {
	var header []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Tcp:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Tcp:"))
		if header == nil {
			header = fields
			continue
		}
		if len(fields) != len(header) {
			return tcpCounters{}, fmt.Errorf("collector: snmp Tcp row has %d values for %d columns", len(fields), len(header))
		}
		value := func(name string) (uint64, error) {
			for i, column := range header {
				if column != name {
					continue
				}
				v, err := strconv.ParseUint(fields[i], 10, 64)
				if err != nil {
					return 0, fmt.Errorf("collector: snmp %s: %w", name, err)
				}
				return v, nil
			}
			return 0, fmt.Errorf("collector: snmp has no %s column", name)
		}
		retrans, err := value("RetransSegs")
		if err != nil {
			return tcpCounters{}, err
		}
		out, err := value("OutSegs")
		if err != nil {
			return tcpCounters{}, err
		}
		return tcpCounters{retransSegs: retrans, outSegs: out}, nil
	}
	if err := sc.Err(); err != nil {
		return tcpCounters{}, err
	}
	return tcpCounters{}, fmt.Errorf("collector: no Tcp counters in snmp")
}

func tcpMetrics(cur tcpCounters) []protocol.Metric {
	return []protocol.Metric{
		metric("net.tcp", "count", map[string]string{"measure": "retrans_segs"}, float64(cur.retransSegs), true),
		metric("net.tcp", "count", map[string]string{"measure": "out_segs"}, float64(cur.outSegs), true),
	}
}

// tcpRetransPct is delta retransmits over delta segments sent. A reset counter
// makes the ratio meaningless, so it is unavailable rather than zero.
func tcpRetransPct(prev, cur tcpCounters) protocol.Metric {
	if cur.retransSegs < prev.retransSegs || cur.outSegs < prev.outSegs {
		return metric("net.tcp.retrans.pct", "pct", nil, 0, false)
	}
	sent := cur.outSegs - prev.outSegs
	if sent == 0 {
		// No segments sent in the window: a 0% ratio would claim a measurement
		// that was never taken.
		return metric("net.tcp.retrans.pct", "pct", nil, 0, false)
	}
	return metric("net.tcp.retrans.pct", "pct", nil,
		float64(cur.retransSegs-prev.retransSegs)/float64(sent)*100, true)
}

func unavailableTCP() []protocol.Metric {
	return []protocol.Metric{
		metric("net.tcp", "count", map[string]string{"measure": "retrans_segs"}, 0, false),
		metric("net.tcp", "count", map[string]string{"measure": "out_segs"}, 0, false),
		metric("net.tcp.retrans.pct", "pct", nil, 0, false),
	}
}
