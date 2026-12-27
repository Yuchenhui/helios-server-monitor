package collector

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

func parseUptime(r io.Reader) (float64, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	if !sc.Scan() {
		return 0, fmt.Errorf("collector: empty uptime file")
	}
	fields := strings.Fields(sc.Text())
	if len(fields) == 0 {
		return 0, fmt.Errorf("collector: empty uptime line")
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("collector: uptime: %w", err)
	}
	return seconds, nil
}

// netCounters holds the cumulative interface counters Helios stores. Rates are
// derived by the caller; the raw counters are what make a reset detectable.
type netCounters struct {
	rx, tx         uint64
	rxDrop, txDrop uint64
}

func parseNetDev(r io.Reader) (map[string]netCounters, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	out := make(map[string]netCounters)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "Inter-|") || strings.HasPrefix(text, " face") {
			continue
		}
		name, rest, ok := strings.Cut(text, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 12 {
			return nil, fmt.Errorf("collector: net/dev line %d has %d fields", line, len(fields))
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: net/dev rx: %w", err)
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: net/dev tx: %w", err)
		}
		rxDrop, err := strconv.ParseUint(fields[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: net/dev rx drop: %w", err)
		}
		txDrop, err := strconv.ParseUint(fields[11], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: net/dev tx drop: %w", err)
		}
		out[strings.TrimSpace(name)] = netCounters{rx: rx, tx: tx, rxDrop: rxDrop, txDrop: txDrop}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("collector: net/dev has no interfaces")
	}
	return out, nil
}

type diskCounters struct {
	read, write uint64 // sectors (512 bytes)
}

func parseDiskStats(r io.Reader) (map[string]diskCounters, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	out := make(map[string]diskCounters)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		name := fields[2]
		read, err := strconv.ParseUint(fields[5], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: diskstats read sectors: %w", err)
		}
		write, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("collector: diskstats write sectors: %w", err)
		}
		out[name] = diskCounters{read: read, write: write}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("collector: diskstats is empty")
	}
	return out, nil
}

// isPartitionOrPseudo skips partitions (trailing digit), loop and ram devices.
// Configured devices bypass this filter.
func isPartitionOrPseudo(name string) bool {
	if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
		return true
	}
	if name == "" {
		return true
	}
	last := name[len(name)-1]
	return last >= '0' && last <= '9'
}

func sortStrings(list []string) {
	sort.Strings(list)
}
