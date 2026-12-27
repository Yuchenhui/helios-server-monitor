package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func ztime(t *testing.T, text string) ZTime {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		t.Fatalf("fixture time %q: %v", text, err)
	}
	return ZTime{Time: parsed}
}

func num(v float64) *float64 { return &v }
func integer(v int) *int     { return &v }

func fastFixture(t *testing.T) *PatrolFast {
	state, health := "running", "healthy"
	_ = state
	_ = health
	return &PatrolFast{
		ObservedAt:  ztime(t, "2026-01-01T00:00:00Z"),
		Docker:      "ok",
		Containers:  &[]PatrolContainer{{Name: "demo-api", Image: "demo:1", State: "running", Health: "healthy", Restarts: integer(0), OOM: boolPtr(false), MemoryBytes: num(400000), CPUPct: num(101.5)}},
		Services:    &[]PatrolService{{Name: "web.service", State: "active"}},
		FailedUnits: integer(0),
	}
}

func boolPtr(v bool) *bool { return &v }

func dailyFixture(t *testing.T) *PatrolDaily {
	firewall := "active"
	return &PatrolDaily{
		ObservedAt:         ztime(t, "2026-01-01T00:00:00Z"),
		Manager:            "apt",
		IndexState:         "ok",
		IndexAgeHours:      num(2.5),
		Pending:            integer(2),
		Updates:            &[]PatrolUpdate{{Name: "sample", Version: "2.0"}},
		Events:             &[]PatrolEvent{{At: ztime(t, "2026-01-01T00:00:00Z"), Action: "install", Name: "example", Version: "1.2"}},
		CertDays:           num(35),
		LastBackupAgeHours: num(3.5),
		SSHFailed:          integer(1),
		Banned:             integer(0),
		Firewall:           &firewall,
		RebootRequired:     boolPtr(false),
		Repositories:       &[]PatrolRepo{{Name: "security", State: "ok", AgeHours: num(2.5)}},
	}
}

func TestPatrolSectionsRoundTrip(t *testing.T) {
	fast := fastFixture(t)
	raw, err := json.Marshal(fast)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePatrolFast(raw)
	if err != nil {
		t.Fatalf("parse fast: %v", err)
	}
	if parsed.Containers == nil || len(*parsed.Containers) != 1 {
		t.Fatalf("containers: %+v", parsed.Containers)
	}
	if got := (*parsed.Containers)[0].CPUPct; got == nil || *got != 101.5 {
		t.Fatalf("per-core cpu above 100 must survive: %v", got)
	}

	daily := dailyFixture(t)
	raw, err = json.Marshal(daily)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePatrolDaily(raw); err != nil {
		t.Fatalf("parse daily: %v", err)
	}
}

// An expired certificate reports a negative day count. It must round-trip and
// must not take the rest of the daily section down with it.
func TestPatrolCertDaysMayBeNegative(t *testing.T) {
	daily := dailyFixture(t)
	daily.CertDays = num(-3.5)
	raw, err := json.Marshal(daily)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePatrolDaily(raw)
	if err != nil {
		t.Fatalf("expired certificate must be accepted: %v", err)
	}
	if parsed.CertDays == nil || *parsed.CertDays != -3.5 {
		t.Fatalf("cert_days: %v", parsed.CertDays)
	}
	if parsed.Pending == nil || *parsed.Pending != 2 || parsed.Repositories == nil {
		t.Fatal("negative cert_days must not drop the other daily fields")
	}
}

func TestPatrolImageAcceptsRegistryPortsAndTags(t *testing.T) {
	for _, image := range []string{
		"demo:1",
		"demo",
		"ghcr.io/org/app:2.1",
		"registry.example:5000/app:1",
		"registry.example:5000/team/app",
	} {
		fast := fastFixture(t)
		(*fast.Containers)[0].Image = image
		raw, err := json.Marshal(fast)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePatrolFast(raw); err != nil {
			t.Errorf("image %q rejected: %v", image, err)
		}
	}
	for _, image := range []string{
		"https://registry.example/app:1",
		"user:secret@registry/app",
		"demo:1 && rm -rf /",
		"demo image",
	} {
		fast := fastFixture(t)
		(*fast.Containers)[0].Image = image
		raw, err := json.Marshal(fast)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePatrolFast(raw); err == nil {
			t.Errorf("image %q accepted", image)
		}
	}
}

func TestPatrolVersionAcceptsDebianAndRPMForms(t *testing.T) {
	for _, version := range []string{
		"2.0",
		"1:2.3.4~rc1-1+deb12u1",
		"1.2-1:amd64",
		"2.9.1-1.el8_9",
		"1.0-1.el9.noarch",
	} {
		daily := dailyFixture(t)
		daily.Updates = &[]PatrolUpdate{{Name: "pkg", Version: version}}
		raw, err := json.Marshal(daily)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePatrolDaily(raw); err != nil {
			t.Errorf("version %q rejected: %v", version, err)
		}
	}
}

func TestPatrolRejectsFreeTextAndUnknownKeys(t *testing.T) {
	cases := map[string]string{
		"unknown key":       `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","command":"rm -rf /"}`,
		"bad docker enum":   `{"observed_at":"2026-01-01T00:00:00Z","docker":"maybe"}`,
		"url as image":      `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","containers":[{"name":"a","image":"https://registry.example/x:1","state":"running","health":"none"}]}`,
		"space in name":     `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","containers":[{"name":"a b","image":"demo:1","state":"running","health":"none"}]}`,
		"bad state":         `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","containers":[{"name":"a","image":"demo:1","state":"exploded","health":"none"}]}`,
		"bad health":        `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","containers":[{"name":"a","image":"demo:1","state":"running","health":"sick"}]}`,
		"negative restarts": `{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","containers":[{"name":"a","image":"demo:1","state":"running","health":"none","restarts":-1}]}`,
		"fractional time":   `{"observed_at":"2026-01-01T00:00:00.5Z","docker":"ok"}`,
		"offset time":       `{"observed_at":"2026-01-01T00:00:00+02:00","docker":"ok"}`,
		"missing time":      `{"docker":"ok"}`,
		"string number":     `{"observed_at":"2026-01-01T00:00:00Z","manager":"apt","index_state":"ok","pending":"2"}`,
		"bad action":        `{"observed_at":"2026-01-01T00:00:00Z","manager":"apt","index_state":"ok","events":[{"at":"2026-01-01T00:00:00Z","action":"purge","name":"x"}]}`,
	}
	for name, body := range cases {
		var err error
		switch {
		case strings.Contains(body, `"manager"`):
			_, err = ParsePatrolDaily([]byte(body))
		default:
			_, err = ParsePatrolFast([]byte(body))
		}
		if err == nil {
			t.Errorf("%s: accepted invalid payload %s", name, body)
		}
	}
}

func TestPatrolCapsAndBounds(t *testing.T) {
	containers := make([]PatrolContainer, MaxPatrolContainers+1)
	for i := range containers {
		containers[i] = PatrolContainer{Name: fmt.Sprintf("c%d", i), Image: "demo:1", State: "running", Health: "none"}
	}
	fast := &PatrolFast{ObservedAt: ztime(t, "2026-01-01T00:00:00Z"), Docker: "ok", Containers: &containers}
	if err := fast.Validate(); err == nil {
		t.Fatal("container cap not enforced")
	}

	events := make([]PatrolEvent, MaxPatrolEvents+1)
	for i := range events {
		events[i] = PatrolEvent{At: ztime(t, "2026-01-01T00:00:00Z"), Action: "install", Name: "pkg"}
	}
	daily := &PatrolDaily{
		ObservedAt: ztime(t, "2026-01-01T00:00:00Z"), Manager: "apt", IndexState: "ok",
		Events: &events,
	}
	if err := daily.Validate(); err == nil {
		t.Fatal("event cap not enforced")
	}
}

func TestPatrolDistinguishesNullFromEmpty(t *testing.T) {
	empty := []PatrolService{}
	fast := &PatrolFast{ObservedAt: ztime(t, "2026-01-01T00:00:00Z"), Docker: "ok", Services: &empty}
	raw, err := json.Marshal(fast)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"services":[]`) {
		t.Fatalf("empty list must stay an empty list: %s", raw)
	}
	if !strings.Contains(string(raw), `"containers":null`) {
		t.Fatalf("not collected must stay null: %s", raw)
	}
}

func TestPatrolSizeLimits(t *testing.T) {
	big := []byte(`{"observed_at":"2026-01-01T00:00:00Z","docker":"ok","pad":"` +
		strings.Repeat("x", PatrolFastMaxBytes) + `"}`)
	if _, err := ParsePatrolFast(big); err == nil {
		t.Fatal("oversized fast section accepted")
	}
	if _, err := ParsePatrolDaily(big); err == nil {
		t.Fatal("oversized daily section accepted")
	}
}

func TestReportValidationIncludesPatrol(t *testing.T) {
	report := &Report{
		Schema: SchemaVersion, NodeID: "node-alpha", SampleID: strings.Repeat("a", 32),
		ObservedAt: time.Now().UTC(), Collector: "0.2.0",
		Metrics: []Metric{{Name: "uptime.s", Unit: "seconds", Value: 1, Available: true}},
		Patrol:  &Patrol{Fast: &PatrolFast{ObservedAt: ztime(t, "2026-01-01T00:00:00Z"), Docker: "broken"}},
	}
	if err := report.Validate(); err == nil {
		t.Fatal("report with an invalid patrol must not validate")
	}
	report.Patrol = nil
	if err := report.Validate(); err != nil {
		t.Fatalf("legacy report without patrol must stay valid: %v", err)
	}
}
