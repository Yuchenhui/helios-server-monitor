package inspection

import (
	"strings"
	"testing"
	"time"
)

const validSummary = `{
  "schema": 1,
  "node_id": "node-alpha",
  "observed_at": "2026-12-26T02:00:00Z",
  "checks": [
    {"id": "pkg.security", "status": "fail", "value": 3, "unit": "count"},
    {"id": "backup.last_age", "status": "pass", "value": 14, "unit": "hours"},
    {"id": "sec.fail2ban", "status": "pass", "value": 1, "unit": "state"},
    {"id": "img.outdated", "status": "unknown"}
  ]
}`

func TestParseValidSummary(t *testing.T) {
	summaries, err := ParseFile([]byte(validSummary))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(summaries) != 1 {
		t.Fatalf("summaries: %d", len(summaries))
	}
	totals := summaries[0].Totals()
	if totals.Total != 4 || totals.Pass != 2 || totals.Fail != 1 || totals.Unknown != 1 {
		t.Fatalf("totals: %+v", totals)
	}
}

func TestTotalsAreDynamicNotFixed(t *testing.T) {
	// Three checks must report three, never an assumed fleet-wide count.
	body := `{"schema":1,"node_id":"node-beta","observed_at":"2026-12-26T02:00:00Z","checks":[
	  {"id":"pkg.upgradable","status":"pass","value":0,"unit":"count"},
	  {"id":"cert.expiring","status":"unknown"},
	  {"id":"svc.failed","status":"fail","value":2,"unit":"count"}]}`
	summaries, err := ParseFile([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	totals := summaries[0].Totals()
	if totals.Total != 3 || totals.Pass != 1 || totals.Fail != 1 || totals.Unknown != 1 {
		t.Fatalf("totals: %+v", totals)
	}
}

func TestParseRejectsUnauthorizedContent(t *testing.T) {
	cases := map[string]string{
		"unknown field":    `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","hostname":"web-01","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"free text log":    `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count","detail":"apt output"}]}`,
		"unknown check":    `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"disk.smart","status":"pass"}]}`,
		"hostname node":    `{"schema":1,"node_id":"web-01.example.com","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"ip node":          `{"schema":1,"node_id":"10.0.0.1","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"path node":        `{"schema":1,"node_id":"/srv/web","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"value on unknown": `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"unknown","value":5,"unit":"count"}]}`,
		"missing value":    `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.security","status":"fail","unit":"count"}]}`,
		"wrong unit":       `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.security","status":"fail","value":3,"unit":"bytes"}]}`,
		"negative count":   `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"svc.failed","status":"fail","value":-1,"unit":"count"}]}`,
		"state above one":  `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"sec.fail2ban","status":"fail","value":7,"unit":"state"}]}`,
		"duplicate check":  `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"},{"id":"pkg.held","status":"fail","value":1,"unit":"count"}]}`,
		"local timezone":   `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00+08:00","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"wrong schema":     `{"schema":2,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`,
		"no checks":        `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[]}`,
		"trailing data":    validSummary + `{"schema":1}`,
		"bad status":       `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"warn","value":0,"unit":"count"}]}`,
	}
	for name, body := range cases {
		if _, err := ParseFile([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSignedDriftAllowed(t *testing.T) {
	body := `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[
	  {"id":"time.drift","status":"fail","value":-1.5,"unit":"seconds"}]}`
	summaries, err := ParseFile([]byte(body))
	if err != nil {
		t.Fatalf("negative drift rejected: %v", err)
	}
	if v := summaries[0].Checks[0].Value; v == nil || *v != -1.5 {
		t.Fatalf("value: %v", v)
	}
}

func TestParseArrayForm(t *testing.T) {
	body := `[
	  {"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]},
	  {"schema":1,"node_id":"node-bravo","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"fail","value":2,"unit":"count"}]}
	]`
	summaries, err := ParseFile([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(summaries) != 2 || summaries[1].NodeID != "node-bravo" {
		t.Fatalf("summaries: %+v", summaries)
	}
}

func TestDuplicateSummaryInFileRejected(t *testing.T) {
	one := `{"schema":1,"node_id":"node-alpha","observed_at":"2026-12-26T02:00:00Z","checks":[{"id":"pkg.held","status":"pass","value":0,"unit":"count"}]}`
	if _, err := ParseFile([]byte("[" + one + "," + one + "]")); err == nil {
		t.Fatal("duplicate summary accepted")
	}
}

func TestCheckIDListIsStable(t *testing.T) {
	ids := CheckIDs()
	if len(ids) != 14 {
		t.Fatalf("vocabulary: %d", len(ids))
	}
	for _, id := range ids {
		if _, ok := checkSpecs[id]; !ok {
			t.Errorf("%s has no spec", id)
		}
	}
	if strings.Contains(strings.Join(ids, ","), "145") {
		t.Error("vocabulary must not encode a fixed total")
	}
}

func TestObservedAtMustBeUTC(t *testing.T) {
	s := Summary{Schema: 1, NodeID: "node-alpha", ObservedAt: time.Now()}
	if err := s.Validate(); err == nil {
		t.Fatal("local timezone accepted")
	}
}
