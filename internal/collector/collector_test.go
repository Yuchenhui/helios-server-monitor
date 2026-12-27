package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

const (
	fixtureStat1 = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 100 0 50 800 50 0 0 0 0 0\n"
	fixtureStat2 = "cpu  250 0 80 950 70 0 0 0 0 0\ncpu0 250 0 80 950 70 0 0 0 0 0\n"
	fixtureMem   = "MemTotal:       1000000 kB\nMemFree:         100000 kB\nMemAvailable:    400000 kB\n" +
		"Buffers:          20000 kB\nCached:          100000 kB\nSReclaimable:     10000 kB\n" +
		"SwapTotal:       200000 kB\nSwapFree:        150000 kB\n"
	fixtureNet1 = "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\n" +
		"  eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n"
	fixtureNet2 = "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\n" +
		"  eth0: 2500 0 0 0 0 0 0 0 3500 0 0 0 0 0 0 0\n"
	fixtureDisk1 = "   8       0 sda 100 0 1000 0 200 0 2000 0 0 0 0\n" +
		"   8       1 sda1 50 0 400 0 100 0 900 0 0 0 0\n"
	fixtureDisk2 = "   8       0 sda 110 0 1300 0 210 0 2300 0 0 0 0\n" +
		"   8       1 sda1 60 0 600 0 110 0 1000 0 0 0 0\n"
)

func writeFixture(t *testing.T, root, name, body string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, root, "stat", fixtureStat1)
	writeFixture(t, root, "meminfo", fixtureMem)
	writeFixture(t, root, "uptime", "98765.43 12345.00\n")
	writeFixture(t, root, "net/dev", fixtureNet1)
	writeFixture(t, root, "diskstats", fixtureDisk1)
	return root
}

func findMetric(t *testing.T, metrics []protocol.Metric, name string, dims map[string]string) protocol.Metric {
	t.Helper()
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
			return m
		}
	}
	t.Fatalf("metric %s%v not found in %d metrics", name, dims, len(metrics))
	return protocol.Metric{}
}

func TestSamplerRatesAcrossTwoReads(t *testing.T) {
	root := fixtureRoot(t)
	base := time.Unix(1768464000, 0).UTC()
	now := base
	s := New(root)
	s.Mounts = []string{root}
	s.Now = func() time.Time { return now }

	_, first := s.Sample()
	if m := findMetric(t, first, "cpu.pct", map[string]string{"mode": "total"}); m.Available {
		t.Error("first sample must not invent a CPU rate")
	}
	if m := findMetric(t, first, "mem.used", map[string]string{"measure": "used"}); !m.Available || m.Value != 600000*1024 {
		t.Errorf("used bytes: %+v", m)
	}
	if m := findMetric(t, first, "mem.used", map[string]string{"measure": "cache"}); m.Value != 130000*1024 {
		t.Errorf("cache bytes: %+v", m)
	}
	if m := findMetric(t, first, "mem.used", map[string]string{"measure": "swap_used"}); m.Value != 50000*1024 {
		t.Errorf("swap bytes: %+v", m)
	}
	if m := findMetric(t, first, "uptime.s", nil); m.Value != 98765.43 {
		t.Errorf("uptime: %+v", m)
	}

	writeFixture(t, root, "stat", fixtureStat2)
	writeFixture(t, root, "net/dev", fixtureNet2)
	writeFixture(t, root, "diskstats", fixtureDisk2)
	now = base.Add(15 * time.Second)
	observed, second := s.Sample()
	if !observed.Equal(now) {
		t.Fatalf("observation time %v", observed)
	}

	cpu := findMetric(t, second, "cpu.pct", map[string]string{"mode": "total"})
	if !cpu.Available || cpu.Value < 51 || cpu.Value > 52 {
		t.Errorf("cpu total: %+v", cpu)
	}
	user := findMetric(t, second, "cpu.pct", map[string]string{"mode": "user"})
	if user.Value < 42 || user.Value > 43 {
		t.Errorf("cpu user: %+v", user)
	}
	idle := findMetric(t, second, "cpu.pct", map[string]string{"mode": "idle"})
	if idle.Value < 42 || idle.Value > 43 {
		t.Errorf("cpu idle: %+v", idle)
	}

	rx := findMetric(t, second, "net.rx", map[string]string{"interface": "eth0"})
	if !rx.Available || rx.Value != 100 {
		t.Errorf("rx rate: %+v", rx)
	}
	if _, ok := findMetricOptional(second, "net.rx", map[string]string{"interface": "lo"}); ok {
		t.Error("loopback should be excluded by default")
	}

	read := findMetric(t, second, "disk.io", map[string]string{"device": "sda", "direction": "read"})
	if !read.Available || read.Value != 300*512.0/15 {
		t.Errorf("disk read rate: %+v", read)
	}
	write := findMetric(t, second, "disk.io", map[string]string{"device": "sda", "direction": "write"})
	if write.Value != 300*512.0/15 {
		t.Errorf("disk write rate: %+v", write)
	}

	mount := findMetric(t, second, "disk.used.pct", map[string]string{"mount": root})
	if runtime.GOOS == "linux" {
		if !mount.Available || mount.Value < 0 || mount.Value > 100 {
			t.Errorf("mount usage: %+v", mount)
		}
	} else if mount.Available {
		t.Errorf("mount usage must be unavailable off linux: %+v", mount)
	}
}

func findMetricOptional(metrics []protocol.Metric, name string, dims map[string]string) (protocol.Metric, bool) {
	for _, m := range metrics {
		if m.Name == name && len(m.Dims) == len(dims) && m.Dims["interface"] == dims["interface"] {
			return m, true
		}
	}
	return protocol.Metric{}, false
}

func TestSamplerMissingSourcesAreUnavailable(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	s.Now = func() time.Time { return time.Unix(1768464000, 0).UTC() }
	_, metrics := s.Sample()
	for _, name := range []string{"cpu.pct", "mem.used", "uptime.s"} {
		found := false
		for _, m := range metrics {
			if m.Name == name {
				found = true
				if m.Available {
					t.Errorf("%s reported available without a source", name)
				}
			}
		}
		if !found {
			t.Errorf("%s missing entirely", name)
		}
	}
}

func TestUnreadableInterfaceStaysVisible(t *testing.T) {
	root := fixtureRoot(t)
	base := time.Unix(1768464000, 0).UTC()
	now := base
	s := New(root)
	s.Now = func() time.Time { return now }
	if _, first := s.Sample(); len(first) == 0 {
		t.Fatal("no metrics")
	}
	if err := os.Remove(filepath.Join(root, "net/dev")); err != nil {
		t.Fatal(err)
	}
	now = base.Add(15 * time.Second)
	_, metrics := s.Sample()
	rx := findMetric(t, metrics, "net.rx", map[string]string{"interface": "eth0"})
	if rx.Available {
		t.Errorf("unreadable source reported as available: %+v", rx)
	}
}

func TestNetCounterResetIsUnavailable(t *testing.T) {
	root := fixtureRoot(t)
	base := time.Unix(1768464000, 0).UTC()
	now := base
	s := New(root)
	s.Now = func() time.Time { return now }
	s.Sample()

	reset := "Inter-|   Receive |  Transmit\n" +
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
		"  eth0: 10 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n"
	writeFixture(t, root, "net/dev", reset)
	now = base.Add(15 * time.Second)
	_, metrics := s.Sample()
	rx := findMetric(t, metrics, "net.rx", map[string]string{"interface": "eth0"})
	if rx.Available {
		t.Error("counter reset produced a rate")
	}
}

func TestServiceProbeStates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	up := Service{Alias: "api", URL: server.URL}
	if err := up.Validate(); err != nil {
		t.Fatalf("loopback service rejected: %v", err)
	}
	metrics := ProbeServices(context.Background(), []Service{up}, time.Second)
	if state := findMetric(t, metrics, "service.state", map[string]string{"service": "api"}); !state.Available || state.Value != 1 {
		t.Errorf("up state: %+v", state)
	}
	latency := findMetric(t, metrics, "service.latency", map[string]string{"service": "api"})
	if !latency.Available || latency.Value < 0 {
		t.Errorf("latency: %+v", latency)
	}

	down := Service{Alias: "closed", URL: "http://127.0.0.1:1/health"}
	metrics = ProbeServices(context.Background(), []Service{down}, 500*time.Millisecond)
	if state := findMetric(t, metrics, "service.state", map[string]string{"service": "closed"}); !state.Available || state.Value != 0 {
		t.Errorf("down state: %+v", state)
	}
	if latency := findMetric(t, metrics, "service.latency", map[string]string{"service": "closed"}); latency.Available {
		t.Errorf("failed probe must not report latency: %+v", latency)
	}
}

func TestServiceValidateRejectsRemoteTargets(t *testing.T) {
	bad := []Service{
		{Alias: "remote", URL: "http://192.0.2.10:8080/"},
		{Alias: "dns", URL: "http://localhost:8080/"},
		{Alias: "https", URL: "https://127.0.0.1:8443/"},
		{Alias: "creds", URL: "http://user:pass@127.0.0.1:8080/"},
		{Alias: "Bad Alias", URL: "http://127.0.0.1:8080/"},
		{Alias: "noport", URL: "http://127.0.0.1/"},
	}
	for _, svc := range bad {
		if err := svc.Validate(); err == nil {
			t.Errorf("%s accepted", svc.Alias)
		}
	}
	if err := (Service{Alias: "ipv6", URL: "http://[::1]:9000/"}).Validate(); err != nil {
		t.Errorf("ipv6 loopback rejected: %v", err)
	}
}

func TestParseRejectsTruncatedSources(t *testing.T) {
	if _, err := parseCPUStat(strings.NewReader("cpu 1 2 3\n")); err == nil {
		t.Error("short cpu line accepted")
	}
	if _, err := parseMemInfo(strings.NewReader("MemTotal: 100 kB\n")); err == nil {
		t.Error("meminfo without MemAvailable accepted")
	}
	if _, err := parseUptime(strings.NewReader("\n")); err == nil {
		t.Error("empty uptime accepted")
	}
}
