package collector

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

const (
	fixtureLoad   = "0.42 0.55 0.61 2/345 6789\n"
	fixturePSICPU = "some avg10=1.25 avg60=0.40 avg300=0.10 total=1234\n"
	fixturePSIMem = "some avg10=0.00 avg60=0.01 avg300=0.02 total=10\n" +
		"full avg10=0.00 avg60=0.00 avg300=0.01 total=5\n"
	fixtureTCPSnmp1 = "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n" +
		"Tcp: 1 200 120000 -1 10 20 0 0 3 1000 900 9 0 1\n"
	fixtureTCPSnmp2 = "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n" +
		"Tcp: 1 200 120000 -1 10 20 0 0 3 2000 1800 27 0 1\n"
)

func extendFixture(t *testing.T, root string) {
	t.Helper()
	writeFixture(t, root, "loadavg", fixtureLoad)
	writeFixture(t, root, "pressure/cpu", fixturePSICPU)
	writeFixture(t, root, "pressure/memory", fixturePSIMem)
	writeFixture(t, root, "pressure/io", fixturePSIMem)
	writeFixture(t, root, "net/snmp", fixtureTCPSnmp1)
}

func TestLoadAverageWindows(t *testing.T) {
	load, err := parseLoadAvg(strings.NewReader(fixtureLoad))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if load[0] != 0.42 || load[1] != 0.55 || load[2] != 0.61 {
		t.Fatalf("windows: %v", load)
	}
	metrics := loadMetrics(load)
	for i, window := range []string{"1", "5", "15"} {
		m := findMetric(t, metrics, "load.avg", map[string]string{"window": window})
		if !m.Available || m.Unit != "count" {
			t.Errorf("%s: %+v", window, m)
		}
		if m.Value != load[i] {
			t.Errorf("%s value %v want %v", window, m.Value, load[i])
		}
	}
	if _, err := parseLoadAvg(strings.NewReader("0.1 0.2\n")); err == nil {
		t.Error("truncated loadavg accepted")
	}
	if _, err := parseLoadAvg(strings.NewReader("-1 0 0\n")); err == nil {
		t.Error("negative load accepted")
	}
}

func TestPressureMetricsKeepPublishedScopesOnly(t *testing.T) {
	samples, err := parsePSI(strings.NewReader(fixturePSIMem))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	metrics := psiMetrics("memory", samples)
	full := findMetric(t, metrics, "psi.avg", map[string]string{"resource": "memory", "scope": "full", "window": "300"})
	if !full.Available || full.Value != 0.01 {
		t.Errorf("full avg300: %+v", full)
	}

	// cpu publishes only "some"; a "full" series must not be invented.
	cpuSamples, err := parsePSI(strings.NewReader(fixturePSICPU))
	if err != nil {
		t.Fatalf("parse cpu: %v", err)
	}
	cpuMetrics := psiMetrics("cpu", cpuSamples)
	if _, ok := findMetricOK(cpuMetrics, "psi.avg", map[string]string{"resource": "cpu", "scope": "full", "window": "10"}); ok {
		t.Fatal("cpu scope=full fabricated")
	}
	some := findMetric(t, cpuMetrics, "psi.avg", map[string]string{"resource": "cpu", "scope": "some", "window": "10"})
	if !some.Available || some.Value != 1.25 {
		t.Errorf("cpu some avg10: %+v", some)
	}
}

func findMetricOK(metrics []protocol.Metric, name string, dims map[string]string) (protocol.Metric, bool) {
	for _, m := range metrics {
		if m.Name != name || len(m.Dims) != len(dims) {
			continue
		}
		match := true
		for k, v := range dims {
			if m.Dims[k] != v {
				match = false
				break
			}
		}
		if match {
			return m, true
		}
	}
	return protocol.Metric{}, false
}

func TestTCPCountersAndRetransmitRatio(t *testing.T) {
	prev, err := parseTCPSnmp(strings.NewReader(fixtureTCPSnmp1))
	if err != nil {
		t.Fatalf("parse prev: %v", err)
	}
	cur, err := parseTCPSnmp(strings.NewReader(fixtureTCPSnmp2))
	if err != nil {
		t.Fatalf("parse cur: %v", err)
	}
	if prev.retransSegs != 9 || prev.outSegs != 900 {
		t.Fatalf("prev counters: %+v", prev)
	}
	// 18 retransmits over 900 segments sent is 2%.
	ratio := tcpRetransPct(prev, cur)
	if !ratio.Available || ratio.Value < 1.99 || ratio.Value > 2.01 {
		t.Fatalf("retrans ratio: %+v", ratio)
	}

	reset := tcpCounters{retransSegs: 1, outSegs: 10}
	if r := tcpRetransPct(cur, reset); r.Available {
		t.Fatalf("reset counters produced a ratio: %+v", r)
	}
	if r := tcpRetransPct(cur, cur); r.Available {
		t.Fatalf("zero traffic produced a ratio: %+v", r)
	}
}

func TestDiskPercentMatchesDf(t *testing.T) {
	cases := []struct {
		name  string
		usage diskUsage
		want  float64
	}{
		{"empty", diskUsage{usedBytes: 0, availBytes: 1000}, 0},
		{"rounds up", diskUsage{usedBytes: 1, availBytes: 1000}, 1},
		{"two thirds", diskUsage{usedBytes: 600, availBytes: 300}, 67},
		{"full", diskUsage{usedBytes: 1000, availBytes: 0}, 100},
	}
	for _, tc := range cases {
		if got := usedPercent(tc.usage); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
	// Inodes: 10 of 40 used is 25%; one inode used is still 1%, not 0%.
	if got := inodePercent(diskUsage{inodesTotal: 40, inodesUsed: 10}); got != 25 {
		t.Errorf("inode percent: %v", got)
	}
	if got := inodePercent(diskUsage{inodesTotal: 4000, inodesUsed: 1}); got != 1 {
		t.Errorf("single inode: %v", got)
	}
}

func TestDiskMetricsCarryDfFields(t *testing.T) {
	usage := diskUsage{
		totalBytes: 1000, usedBytes: 600, freeBytes: 400, availBytes: 300,
		inodesTotal: 100, inodesUsed: 40, inodesFree: 60, hasInodes: true,
	}
	metrics := diskMetrics("/", usage)
	for _, measure := range []string{"total", "used", "free", "avail"} {
		m := findMetric(t, metrics, "disk.bytes", map[string]string{"mount": "/", "measure": measure})
		if !m.Available {
			t.Errorf("%s unavailable", measure)
		}
	}
	if m := findMetric(t, metrics, "disk.bytes", map[string]string{"mount": "/", "measure": "used"}); m.Value != 600 {
		t.Errorf("used: %+v", m)
	}
	if m := findMetric(t, metrics, "disk.inodes.pct", map[string]string{"mount": "/"}); m.Value != 40 {
		t.Errorf("inode pct: %+v", m)
	}

	noInodes := diskMetrics("/x", diskUsage{totalBytes: 10, usedBytes: 5, availBytes: 5})
	if _, ok := findMetricOK(noInodes, "disk.inodes.pct", map[string]string{"mount": "/x"}); ok {
		t.Error("inode series invented for a filesystem that reports none")
	}
}

func TestSamplerEmitsExtendedMetrics(t *testing.T) {
	root := fixtureRoot(t)
	extendFixture(t, root)
	sys := t.TempDir()
	writeFixture(t, root, "self/cgroup", "0::/system.slice/helios-agent.service\n")
	writeFixture(t, sys, "fs/cgroup/cpu.stat", "usage_usec 999000000\n")
	writeFixture(t, sys, "fs/cgroup/system.slice/helios-agent.service/memory.current", "104857600\n")
	writeFixture(t, sys, "fs/cgroup/system.slice/helios-agent.service/cpu.stat", "usage_usec 2500000\nnr_periods 10\n")

	base := time.Unix(1768464000, 0).UTC()
	now := base
	s := New(root)
	s.SysRoot = sys
	s.Now = func() time.Time { return now }
	s.Sample()

	now = base.Add(15 * time.Second)
	writeFixture(t, root, "net/snmp", fixtureTCPSnmp2)
	_, metrics := s.Sample()

	if m := findMetric(t, metrics, "load.avg", map[string]string{"window": "15"}); !m.Available || m.Value != 0.61 {
		t.Errorf("load15: %+v", m)
	}
	if m := findMetric(t, metrics, "cpu.pct", map[string]string{"mode": "steal"}); m.Name == "" {
		t.Error("steal series missing")
	}
	if m := findMetric(t, metrics, "mem.bytes", map[string]string{"measure": "total"}); !m.Available || m.Value != 1000000*1024 {
		t.Errorf("mem total: %+v", m)
	}
	if m := findMetric(t, metrics, "mem.bytes", map[string]string{"measure": "available"}); m.Value != 400000*1024 {
		t.Errorf("mem available: %+v", m)
	}
	if m := findMetric(t, metrics, "net.bytes", map[string]string{"interface": "eth0", "direction": "rx"}); !m.Available || m.Value != 1000 {
		t.Errorf("cumulative rx: %+v", m)
	}
	if m := findMetric(t, metrics, "net.drops", map[string]string{"interface": "eth0", "direction": "rx"}); !m.Available {
		t.Errorf("rx drops: %+v", m)
	}
	if m := findMetric(t, metrics, "net.tcp", map[string]string{"measure": "retrans_segs"}); !m.Available || m.Value != 27 {
		t.Errorf("retrans counter: %+v", m)
	}
	if m := findMetric(t, metrics, "net.tcp.retrans.pct", nil); !m.Available {
		t.Errorf("retrans ratio: %+v", m)
	}
	if m := findMetric(t, metrics, "cgroup.mem", map[string]string{"scope": "self"}); !m.Available || m.Value != 104857600 {
		t.Errorf("cgroup memory: %+v", m)
	}
	if m := findMetric(t, metrics, "cgroup.cpu", map[string]string{"scope": "self"}); !m.Available || m.Value != 2.5 {
		t.Errorf("cgroup cpu: %+v", m)
	}
	if m := findMetric(t, metrics, "psi.avg", map[string]string{"resource": "cpu", "scope": "some", "window": "60"}); !m.Available || m.Value != 0.4 {
		t.Errorf("psi: %+v", m)
	}
}

func TestSamplerMissingExtendedSourcesAreUnavailable(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	s.SysRoot = t.TempDir()
	s.Now = func() time.Time { return time.Unix(1768464000, 0).UTC() }
	s.Mounts = []string{root}
	_, metrics := s.Sample()

	for _, probe := range []struct {
		name string
		dims map[string]string
	}{
		{"load.avg", map[string]string{"window": "1"}},
		{"psi.avg", map[string]string{"resource": "io", "scope": "full", "window": "300"}},
		{"net.tcp", map[string]string{"measure": "out_segs"}},
		{"net.tcp.retrans.pct", nil},
		{"cgroup.mem", map[string]string{"scope": "self"}},
		{"cgroup.cpu", map[string]string{"scope": "self"}},
		{"disk.used.pct", map[string]string{"mount": root}},
	} {
		m := findMetric(t, metrics, probe.name, probe.dims)
		if m.Available {
			t.Errorf("%s available without a source", probe.name)
		}
	}
}

func TestCgroupParsersRejectMalformed(t *testing.T) {
	if _, err := parseMemoryCurrent(strings.NewReader("")); err == nil {
		t.Error("empty memory.current accepted")
	}
	if _, err := parseMemoryCurrent(strings.NewReader("12MB\n")); err == nil {
		t.Error("non-numeric memory.current accepted")
	}
	if _, err := parseCgroupCPUStat(strings.NewReader("nr_periods 5\n")); err == nil {
		t.Error("cpu.stat without usage_usec accepted")
	}
}

func TestDiskUsageAvailableOnLinuxOnly(t *testing.T) {
	usage, err := readDiskUsage(os.TempDir())
	if runtime.GOOS == "linux" {
		if err != nil {
			t.Fatalf("statfs: %v", err)
		}
		if usage.totalBytes == 0 || usage.usedBytes+usage.freeBytes != usage.totalBytes {
			t.Fatalf("inconsistent usage: %+v", usage)
		}
		return
	}
	if err == nil {
		t.Fatal("filesystem statistics reported off linux")
	}
}

func TestNoFixtureDirLeaksIntoRepo(t *testing.T) {
	// Guard against a test writing next to the source tree.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == "pressure" || entry.Name() == "loadavg" {
			t.Fatalf("fixture %s leaked into the package directory", entry.Name())
		}
	}
}
