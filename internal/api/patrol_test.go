package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func patrolReportBody(nodeID, sampleID, observedAt string, certDays *float64) []byte {
	at, err := time.Parse("2006-01-02T15:04:05Z", observedAt)
	if err != nil {
		panic(err)
	}
	report := protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   sampleID,
		ObservedAt: time.Now().UTC().Truncate(time.Second),
		Collector:  "0.2.0",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 12, Available: true},
		},
		Patrol: &protocol.Patrol{
			Fast: &protocol.PatrolFast{
				ObservedAt: protocol.ZTime{Time: at},
				Docker:     "ok",
				Containers: &[]protocol.PatrolContainer{},
			},
			Daily: &protocol.PatrolDaily{
				ObservedAt: protocol.ZTime{Time: at},
				Manager:    "apt",
				IndexState: "ok",
				CertDays:   certDays,
			},
		},
	}
	body, err := json.Marshal(report)
	if err != nil {
		panic(err)
	}
	return body
}

type patrolBody struct {
	Now   string `json:"now"`
	Nodes []struct {
		NodeID string          `json:"node_id"`
		Fast   json.RawMessage `json:"fast"`
		Daily  json.RawMessage `json:"daily"`
	} `json:"nodes"`
}

func TestPatrolRequiresSession(t *testing.T) {
	e := newTestEnv(t)
	resp, _ := e.do(t, mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/patrol"))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated patrol: %d", resp.StatusCode)
	}
}

func TestPatrolShapeAndNoStore(t *testing.T) {
	e := newTestEnv(t)
	session := e.login(t)
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/patrol")
	req.AddCookie(session.cookie)
	resp, raw := e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patrol: %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var body patrolBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body.Now == "" || len(body.Nodes) != 1 {
		t.Fatalf("payload: %s", raw)
	}
	// A node that never sent a snapshot is listed with nulls, not with empty
	// objects that a client could mistake for "nothing running".
	if string(body.Nodes[0].Fast) != "null" || string(body.Nodes[0].Daily) != "null" {
		t.Fatalf("unset sections must be null: %s", raw)
	}
}

func TestPatrolStoredAndKeepsNewest(t *testing.T) {
	e := newTestEnv(t)
	session := e.login(t)

	newer := patrolReportBody("node-alpha", "11111111111111111111111111111111", "2026-01-01T02:00:00Z", floatPtr(-2.5))
	resp, _ := e.do(t, e.signed(t, newer, "nonce-patrol-1"))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("deliver newer: %d", resp.StatusCode)
	}
	// Older snapshot in a newer packet must not win.
	// A distinct sample with an older snapshot: the sample is new, the
	// snapshot is not, and only the newer snapshot may be served.
	older := patrolReportBody("node-alpha", "22222222222222222222222222222222", "2026-01-01T01:00:00Z", floatPtr(30))
	resp, _ = e.do(t, e.signed(t, older, "nonce-patrol-2"))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("deliver older: %d", resp.StatusCode)
	}

	read := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/patrol")
	read.AddCookie(session.cookie)
	resp, raw := e.do(t, read)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read: %d", resp.StatusCode)
	}
	var body patrolBody
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Nodes) != 1 {
		t.Fatalf("nodes: %s", raw)
	}
	var daily struct {
		ObservedAt string   `json:"observed_at"`
		CertDays   *float64 `json:"cert_days"`
	}
	if err := json.Unmarshal(body.Nodes[0].Daily, &daily); err != nil {
		t.Fatalf("daily: %v (%s)", err, raw)
	}
	if daily.ObservedAt != "2026-01-01T02:00:00Z" {
		t.Fatalf("older snapshot replaced the newer one: %+v", daily)
	}
	if daily.CertDays == nil || *daily.CertDays != -2.5 {
		t.Fatalf("negative cert_days must round-trip: %v", daily.CertDays)
	}
}

func floatPtr(v float64) *float64 { return &v }
