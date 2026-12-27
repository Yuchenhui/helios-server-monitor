// Package collector reads Linux host counters without privileges, shell or
// subprocesses. Every measurement is optional: an unreadable source yields an
// unavailable metric, never a zero.
package collector

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// Sampler reads counters from a proc filesystem and remembers the previous
// read so rates can be computed. It is not safe for concurrent use.
type Sampler struct {
	ProcRoot   string
	SysRoot    string
	Mounts     []string
	Devices    []string
	Interfaces []string
	Now        func() time.Time

	prevCPU      cpuTimes
	prevNet      map[string]netCounters
	prevDisk     map[string]diskCounters
	prevTCP      tcpCounters
	havePrevTCP  bool
	prevAt       time.Time
	havePrevious bool
}

// New returns a sampler rooted at the given proc directory. The sysfs root is
// the conventional one; tests point it at a fixture tree.
func New(procRoot string) *Sampler {
	return &Sampler{
		ProcRoot: procRoot,
		SysRoot:  "/sys",
		Now:      time.Now,
	}
}

// Sample reads the current counters and returns one observation.
func (s *Sampler) Sample() (time.Time, []protocol.Metric) {
	observed := s.Now().UTC()
	elapsed := observed.Sub(s.prevAt).Seconds()

	var metrics []protocol.Metric
	metrics = append(metrics, s.cpuMetrics(elapsed)...)
	metrics = append(metrics, s.memoryMetrics()...)
	metrics = append(metrics, s.loadMetrics()...)
	metrics = append(metrics, s.uptimeMetrics()...)
	metrics = append(metrics, s.netMetrics(elapsed)...)
	metrics = append(metrics, s.diskIOMetrics(elapsed)...)
	metrics = append(metrics, s.diskUsageMetrics()...)
	metrics = append(metrics, s.pressureMetrics()...)
	metrics = append(metrics, s.tcpMetrics(elapsed)...)
	metrics = append(metrics, s.cgroupMetrics()...)

	s.prevAt = observed
	s.havePrevious = true
	return observed, metrics
}

// cpuMetrics derives percentages from two counter reads. The first sample has
// no window, so every mode is unavailable rather than zero.
func (s *Sampler) cpuMetrics(elapsed float64) []protocol.Metric {
	current, err := s.readCPU()
	if err != nil {
		return unavailableCPU()
	}
	var out []protocol.Metric
	if s.havePrevious && elapsed > 0 {
		out = cpuMetrics(s.prevCPU, current, elapsed)
	} else {
		out = unavailableCPU()
	}
	s.prevCPU = current
	return out
}

func (s *Sampler) memoryMetrics() []protocol.Metric {
	mem, err := s.readMem()
	if err != nil {
		return unavailableMem()
	}
	return memMetrics(mem)
}

func (s *Sampler) loadMetrics() []protocol.Metric {
	load, err := s.readLoad()
	if err != nil {
		return unavailableLoad()
	}
	return loadMetrics(load)
}

func (s *Sampler) uptimeMetrics() []protocol.Metric {
	up, err := s.readUptime()
	if err != nil {
		return []protocol.Metric{metric("uptime.s", "seconds", nil, 0, false)}
	}
	return []protocol.Metric{metric("uptime.s", "seconds", nil, up, true)}
}

// netMetrics emits both the cumulative counters and the derived rates. A
// counter that went backwards is a reset: the rate is unavailable, and the
// cumulative value is simply the new counter value (it is not a rate, so it is
// still a real reading).
func (s *Sampler) netMetrics(elapsed float64) []protocol.Metric {
	current, err := s.readNet()
	var out []protocol.Metric
	for _, iface := range s.interfaces(current) {
		dims := func(direction string) map[string]string {
			return map[string]string{"interface": iface, "direction": direction}
		}
		rateDims := func(direction string) map[string]string {
			return map[string]string{"interface": iface}
		}
		if err != nil {
			out = append(out,
				metric("net.rx", "bytes_per_second", rateDims("rx"), 0, false),
				metric("net.tx", "bytes_per_second", rateDims("tx"), 0, false),
				metric("net.bytes", "bytes", dims("rx"), 0, false),
				metric("net.bytes", "bytes", dims("tx"), 0, false),
				metric("net.drops", "count", dims("rx"), 0, false),
				metric("net.drops", "count", dims("tx"), 0, false),
			)
			continue
		}
		cur, ok := current[iface]
		if !ok {
			out = append(out,
				metric("net.rx", "bytes_per_second", rateDims("rx"), 0, false),
				metric("net.tx", "bytes_per_second", rateDims("tx"), 0, false),
			)
			continue
		}
		out = append(out,
			metric("net.bytes", "bytes", dims("rx"), float64(cur.rx), true),
			metric("net.bytes", "bytes", dims("tx"), float64(cur.tx), true),
			metric("net.drops", "count", dims("rx"), float64(cur.rxDrop), true),
			metric("net.drops", "count", dims("tx"), float64(cur.txDrop), true),
		)
		prev, seen := s.prevNet[iface]
		switch {
		case !s.havePrevious || elapsed <= 0 || !seen:
			out = append(out,
				metric("net.rx", "bytes_per_second", rateDims("rx"), 0, false),
				metric("net.tx", "bytes_per_second", rateDims("tx"), 0, false),
			)
		case cur.rx < prev.rx || cur.tx < prev.tx:
			out = append(out,
				metric("net.rx", "bytes_per_second", rateDims("rx"), 0, false),
				metric("net.tx", "bytes_per_second", rateDims("tx"), 0, false),
			)
		default:
			out = append(out,
				metric("net.rx", "bytes_per_second", rateDims("rx"), float64(cur.rx-prev.rx)/elapsed, true),
				metric("net.tx", "bytes_per_second", rateDims("tx"), float64(cur.tx-prev.tx)/elapsed, true),
			)
		}
	}
	if err == nil {
		s.prevNet = current
	}
	return out
}

func (s *Sampler) diskIOMetrics(elapsed float64) []protocol.Metric {
	current, err := s.readDisk()
	var out []protocol.Metric
	for _, dev := range s.devices(current) {
		for _, dir := range []string{"read", "write"} {
			dims := map[string]string{"device": dev, "direction": dir}
			unavailable := metric("disk.io", "bytes_per_second", dims, 0, false)
			if err != nil || !s.havePrevious || elapsed <= 0 {
				out = append(out, unavailable)
				continue
			}
			cur, ok := current[dev]
			prev, seen := s.prevDisk[dev]
			if !ok || !seen {
				out = append(out, unavailable)
				continue
			}
			from, to := prev.read, cur.read
			if dir == "write" {
				from, to = prev.write, cur.write
			}
			if to < from {
				out = append(out, unavailable)
				continue
			}
			out = append(out, metric("disk.io", "bytes_per_second", dims, float64(to-from)*512/elapsed, true))
		}
	}
	if err == nil {
		s.prevDisk = current
	}
	return out
}

func (s *Sampler) diskUsageMetrics() []protocol.Metric {
	var out []protocol.Metric
	for _, mount := range s.Mounts {
		usage, err := readDiskUsage(mount)
		if err != nil {
			out = append(out, unavailableDisk(mount)...)
			continue
		}
		out = append(out, diskMetrics(mount, usage)...)
	}
	return out
}

// pressureMetrics reads PSI when the kernel exports it. Hiding "not supported"
// behind unavailable values keeps the chart honest on old kernels.
func (s *Sampler) pressureMetrics() []protocol.Metric {
	var out []protocol.Metric
	for _, resource := range psiResources {
		samples, err := s.readPressure(resource)
		if err != nil {
			out = append(out, unavailablePSI(resource, psiScopes(resource))...)
			continue
		}
		out = append(out, psiMetrics(resource, samples)...)
	}
	return out
}

func (s *Sampler) tcpMetrics(elapsed float64) []protocol.Metric {
	current, err := s.readTCP()
	if err != nil {
		s.havePrevTCP = false
		return unavailableTCP()
	}
	out := tcpMetrics(current)
	if s.havePrevTCP && elapsed > 0 {
		out = append(out, tcpRetransPct(s.prevTCP, current))
	} else {
		out = append(out, metric("net.tcp.retrans.pct", "pct", nil, 0, false))
	}
	s.prevTCP = current
	s.havePrevTCP = true
	return out
}

func (s *Sampler) cgroupMetrics() []protocol.Metric {
	// The unified mount's root often has cpu.stat for the entire host. Only
	// use the directory assigned to this process, never a guessed fallback.
	membership, err := os.ReadFile(filepath.Join(s.ProcRoot, "self", "cgroup"))
	if err != nil {
		return cgroupMetrics(nil, nil)
	}
	var dir string
	for _, line := range strings.Split(string(membership), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::/"); ok {
			if rel != "" && !filepath.IsLocal(rel) {
				return cgroupMetrics(nil, nil)
			}
			dir = filepath.Join(s.SysRoot, "fs", "cgroup", rel)
			break
		}
	}
	if dir == "" {
		return cgroupMetrics(nil, nil)
	}
	var memory *uint64
	if value, err := readCgroupMemory(dir); err == nil {
		memory = &value
	}
	var cpu *float64
	if value, err := readCgroupCPU(dir); err == nil {
		cpu = &value
	}
	return cgroupMetrics(memory, cpu)
}

func (s *Sampler) interfaces(current map[string]netCounters) []string {
	if len(s.Interfaces) > 0 {
		return s.Interfaces
	}
	names := make([]string, 0, len(current))
	for name := range current {
		if name == "lo" {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		// Keep reporting interfaces already seen so an unreadable source shows
		// as unavailable instead of silently disappearing from the chart.
		for name := range s.prevNet {
			if name == "lo" {
				continue
			}
			names = append(names, name)
		}
	}
	sortStrings(names)
	return names
}

func (s *Sampler) devices(current map[string]diskCounters) []string {
	if len(s.Devices) > 0 {
		return s.Devices
	}
	names := make([]string, 0, len(current))
	for name := range current {
		if isPartitionOrPseudo(name) {
			continue
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		for name := range s.prevDisk {
			if !isPartitionOrPseudo(name) {
				names = append(names, name)
			}
		}
	}
	sortStrings(names)
	return names
}

func (s *Sampler) read(name string) (*os.File, error) {
	return os.Open(filepath.Join(s.ProcRoot, name))
}

func (s *Sampler) readCPU() (cpuTimes, error) {
	f, err := s.read("stat")
	if err != nil {
		return cpuTimes{}, err
	}
	defer f.Close()
	return parseCPUStat(f)
}

func (s *Sampler) readMem() (memInfo, error) {
	f, err := s.read("meminfo")
	if err != nil {
		return memInfo{}, err
	}
	defer f.Close()
	return parseMemInfo(f)
}

func (s *Sampler) readLoad() ([3]float64, error) {
	f, err := s.read("loadavg")
	if err != nil {
		return [3]float64{}, err
	}
	defer f.Close()
	return parseLoadAvg(f)
}

func (s *Sampler) readUptime() (float64, error) {
	f, err := s.read("uptime")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return parseUptime(f)
}

func (s *Sampler) readNet() (map[string]netCounters, error) {
	f, err := s.read("net/dev")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseNetDev(f)
}

func (s *Sampler) readDisk() (map[string]diskCounters, error) {
	f, err := s.read("diskstats")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseDiskStats(f)
}

func (s *Sampler) readPressure(resource string) ([]psiSample, error) {
	f, err := s.read(filepath.Join("pressure", resource))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parsePSI(f)
}

func (s *Sampler) readTCP() (tcpCounters, error) {
	f, err := s.read("net/snmp")
	if err != nil {
		return tcpCounters{}, err
	}
	defer f.Close()
	return parseTCPSnmp(f)
}

func readCgroupMemory(dir string) (uint64, error) {
	f, err := os.Open(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return parseMemoryCurrent(f)
}

func readCgroupCPU(dir string) (float64, error) {
	f, err := os.Open(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return parseCgroupCPUStat(f)
}
