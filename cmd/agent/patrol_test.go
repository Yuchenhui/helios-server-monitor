package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

const fastFixtureJSON = `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok",` +
	`"containers":[{"name":"demo-api","image":"demo:1","state":"running","health":"healthy","restarts":0,"oom":false,"memory_bytes":400000,"cpu_pct":1.2}],` +
	`"services":[{"name":"web.service","state":"active"}],"failed_units":0}`

const dailyFixtureJSON = `{"observed_at":"2026-01-01T00:00:00Z","manager":"apt","index_state":"ok",` +
	`"pending":2,"updates":[{"name":"sample","version":"1:2.3.4~rc1-1+deb12u1"}],` +
	`"events":[{"at":"2026-01-01T00:00:00Z","action":"install","name":"example","version":"1.2-1:amd64"}],` +
	`"cert_days":-4,"last_backup_age_hours":3.5,"ssh_failed":1,"banned":0,"firewall":"active",` +
	`"reboot_required":false,"repositories":[{"name":"security","state":"ok","age_hours":2.5}]}`

func writePatrolDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPatrolReaderLoadsBothSections(t *testing.T) {
	dir := writePatrolDir(t, map[string]string{
		"fast.json":  fastFixtureJSON,
		"daily.json": dailyFixtureJSON,
	})
	reader := NewPatrolReader(dir, nil)
	patrol := reader.Read(time.Now())
	if patrol == nil || patrol.Fast == nil || patrol.Daily == nil {
		t.Fatalf("expected both sections: %+v", patrol)
	}
	if patrol.Daily.CertDays == nil || *patrol.Daily.CertDays != -4 {
		t.Fatalf("negative cert_days lost: %+v", patrol.Daily.CertDays)
	}
	if (*patrol.Daily.Updates)[0].Version != "1:2.3.4~rc1-1+deb12u1" {
		t.Fatalf("debian version lost: %+v", (*patrol.Daily.Updates)[0])
	}
}

func TestPatrolReaderDisabledWhenNoDirectory(t *testing.T) {
	if got := NewPatrolReader("", nil).Read(time.Now()); got != nil {
		t.Fatalf("disabled reader returned %+v", got)
	}
	var missing *PatrolReader
	if got := missing.Read(time.Now()); got != nil {
		t.Fatalf("nil reader returned %+v", got)
	}
}

// A broken fast file must not take the daily section, or the sample, with it.
func TestPatrolReaderIsolatesMalformedSection(t *testing.T) {
	dir := writePatrolDir(t, map[string]string{
		"fast.json":  `{"observed_at":"2026-01-01T00:00:00Z","docker":"maybe"}`,
		"daily.json": dailyFixtureJSON,
	})
	var logs []string
	reader := NewPatrolReader(dir, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	patrol := reader.Read(time.Now())
	if patrol == nil || patrol.Fast != nil || patrol.Daily == nil {
		t.Fatalf("expected daily only: %+v", patrol)
	}
	// Repeated reads inside the throttle window must not flood the journal.
	for range 3 {
		reader.Read(time.Now())
	}
	fastLogs := 0
	for _, line := range logs {
		if strings.HasPrefix(line, "patrol fast:") {
			fastLogs++
		}
	}
	if fastLogs != 1 {
		t.Fatalf("expected one throttled fast log line, got %d: %v", fastLogs, logs)
	}
}

func TestPatrolReaderRejectsOversizedAndNonRegularFiles(t *testing.T) {
	big := make([]byte, protocol.PatrolFastMaxBytes+1)
	for i := range big {
		big[i] = ' '
	}
	dir := writePatrolDir(t, map[string]string{"daily.json": dailyFixtureJSON})
	if err := os.WriteFile(filepath.Join(dir, "fast.json"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol == nil || patrol.Fast != nil || patrol.Daily == nil {
		t.Fatalf("oversized fast file must be skipped: %+v", patrol)
	}

	dir2 := writePatrolDir(t, map[string]string{"daily.json": dailyFixtureJSON})
	if err := os.Mkdir(filepath.Join(dir2, "fast.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	patrol = NewPatrolReader(dir2, nil).Read(time.Now())
	if patrol == nil || patrol.Fast != nil {
		t.Fatalf("directory must not be read as a section: %+v", patrol)
	}
}

func TestPatrolReaderRefusesSymlink(t *testing.T) {
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(fastFixtureJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dir, "fast.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	patrol := NewPatrolReader(dir, nil).Read(time.Now())
	if patrol != nil && patrol.Fast != nil {
		t.Fatal("symlinked patrol file must be refused")
	}
}

func validReport(t *testing.T) *protocol.Report {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05Z", "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     "node-alpha",
		SampleID:   strings.Repeat("a", 32),
		ObservedAt: time.Now().UTC().Truncate(time.Second),
		Collector:  collectorVersion,
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 7, Available: true},
			{Name: "uptime.s", Unit: "seconds", Value: 60, Available: true},
		},
		Patrol: &protocol.Patrol{
			Fast: &protocol.PatrolFast{ObservedAt: protocol.ZTime{Time: at}, Docker: "ok"},
		},
	}
}

// A section that fails validation is dropped; the host counters still ship.
func TestEncodeReportDropsInvalidSectionButKeepsMetrics(t *testing.T) {
	report := validReport(t)
	report.Patrol.Fast.Docker = "broken-inventory"
	var logs []string
	body, err := encodeReport(report, func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	parsed, err := protocol.Parse(body)
	if err != nil {
		t.Fatalf("delivered body must stay valid: %v", err)
	}
	if parsed.Patrol != nil {
		t.Fatalf("invalid patrol survived: %+v", parsed.Patrol)
	}
	if len(parsed.Metrics) != 2 {
		t.Fatalf("metrics lost: %+v", parsed.Metrics)
	}
	if len(logs) == 0 {
		t.Fatal("dropping a section must be reported")
	}
}

// If a valid digest would push the body over the ceiling, the digest is
// dropped and the counters are kept.
func TestEncodeReportKeepsMetricsOverPatrol(t *testing.T) {
	report := validReport(t)
	name := strings.Repeat("n", 120)
	containers := make([]protocol.PatrolContainer, protocol.MaxPatrolContainers)
	for i := range containers {
		containers[i] = protocol.PatrolContainer{
			Name: fmt.Sprintf("%s%d", name[:110], i), Image: "demo:1", State: "running", Health: "none",
		}
	}
	report.Patrol.Fast.Containers = &containers
	report.Metrics = nil
	for i := range 320 {
		report.Metrics = append(report.Metrics, protocol.Metric{
			Name: "service.state", Unit: "state",
			Dims:  map[string]string{"service": fmt.Sprintf("%s%03d", strings.Repeat("s", 100), i)},
			Value: 1, Available: true,
		})
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= protocol.MaxBodyBytes {
		t.Fatalf("fixture is only %d bytes; it must exceed %d", len(raw), protocol.MaxBodyBytes)
	}
	body, err := encodeReport(report, nil)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if len(body) > protocol.MaxBodyBytes {
		t.Fatalf("body still %d bytes", len(body))
	}
	parsed, err := protocol.Parse(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Patrol != nil {
		t.Fatal("oversized patrol must be dropped")
	}
	if len(parsed.Metrics) != 320 {
		t.Fatalf("metrics lost: %d", len(parsed.Metrics))
	}
}

func TestConfigPatrolDirMustBeAbsoluteAndClean(t *testing.T) {
	base := func() *Config {
		return &Config{NodeID: "node-alpha", Endpoint: "https://helio.invalid", KeyFile: "/tmp/k"}
	}
	// The agent only runs on Linux, but this check is filesystem-based, so the
	// test uses a path that is absolute on the machine running it.
	absolute := filepath.Join(t.TempDir(), "patrol")

	cfg := base()
	cfg.PatrolDir = filepath.Join("relative", "patrol")
	if err := cfg.validate(); err == nil {
		t.Fatal("relative patrol_dir accepted")
	}
	cfg = base()
	cfg.PatrolDir = absolute + string(os.PathSeparator)
	if err := cfg.validate(); err == nil {
		t.Fatal("unclean patrol_dir accepted")
	}
	cfg = base()
	cfg.PatrolDir = absolute
	if err := cfg.validate(); err != nil {
		t.Fatalf("absolute clean patrol_dir rejected: %v", err)
	}
	cfg = base()
	if err := cfg.validate(); err != nil {
		t.Fatalf("empty patrol_dir must stay allowed: %v", err)
	}
}
