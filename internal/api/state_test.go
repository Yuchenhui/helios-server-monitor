package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/inspection"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// seedSample writes one observation straight to storage with explicit times,
// so state assertions do not depend on wall-clock timing.
func seedSample(t *testing.T, e *testEnv, nodeID string, observed, received time.Time, metrics []protocol.Metric) {
	t.Helper()
	if len(metrics) == 0 {
		metrics = []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 12, Available: true},
		}
	}
	rep := &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   hashID(observed),
		ObservedAt: observed.UTC(),
		Collector:  "test",
		Metrics:    metrics,
	}
	if _, err := e.store.Ingest(context.Background(), nodeID, "nonce-"+hashID(observed), received.Add(time.Minute), received, rep); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func hashID(at time.Time) string {
	const digits = "0123456789abcdef"
	hex := make([]byte, 32)
	n := at.UnixNano()
	for i := range hex {
		hex[i] = digits[(n>>uint(4*(31-i)))&0xf]
	}
	return string(hex)
}

func TestNodesExposeCorrectedState(t *testing.T) {
	e := newTestEnv(t)
	base := time.Unix(1768464000, 0).UTC()
	seedSample(t, e, "node-alpha", base.Add(-61*time.Second), base, nil)

	if err := e.store.RegisterNode(context.Background(), "node-bravo", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	e.api.cfg.Store.SetNow(func() time.Time { return base })
	// Both handlers read the same clock the store uses.
	e.api.cfg.Now = func() time.Time { return base }

	session := e.login(t)
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/nodes")
	req.AddCookie(session.cookie)
	resp, body := e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("nodes: %d", resp.StatusCode)
	}
	var listing struct {
		Now               time.Time  `json:"now"`
		StaleAfterSecs    int        `json:"stale_after_secs"`
		LateAfterSecs     int        `json:"late_after_secs"`
		SkewToleranceSecs int        `json:"skew_tolerance_secs"`
		Nodes             []nodeView `json:"nodes"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if listing.StaleAfterSecs != 45 || listing.LateAfterSecs != 60 {
		t.Fatalf("thresholds: %+v", listing)
	}
	if listing.Now.IsZero() {
		t.Fatal("now missing: a client needs it to age values locally")
	}
	byID := map[string]nodeView{}
	for _, node := range listing.Nodes {
		byID[node.NodeID] = node
	}
	if byID["node-alpha"].State != storage.StateLate {
		t.Errorf("node-alpha: %+v", byID["node-alpha"])
	}
	if !byID["node-alpha"].LateBackfill {
		t.Error("late_backfill not exposed")
	}
	if byID["node-bravo"].State != storage.StateNever {
		t.Errorf("node-bravo: %+v", byID["node-bravo"])
	}
	if byID["node-bravo"].LastReceived != nil || byID["node-bravo"].LastObserved != nil {
		t.Error("never-reported node carries timestamps")
	}
}

func TestOverviewIsSingleRequestWithValuesAndInspection(t *testing.T) {
	e := newTestEnv(t)
	base := time.Unix(1768464000, 0).UTC()
	metrics := []protocol.Metric{
		{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 25, Available: true},
		{Name: "mem.bytes", Unit: "bytes", Dims: map[string]string{"measure": "total"}, Value: 1000, Available: true},
		{Name: "mem.bytes", Unit: "bytes", Dims: map[string]string{"measure": "used"}, Value: 250, Available: true},
		{Name: "disk.used.pct", Unit: "pct", Dims: map[string]string{"mount": "/"}, Value: 42, Available: true},
		{Name: "load.avg", Unit: "count", Dims: map[string]string{"window": "1"}, Value: 1.5, Available: true},
		{Name: "uptime.s", Unit: "seconds", Value: 900, Available: true},
	}
	seedSample(t, e, "node-alpha", base.Add(-4*time.Second), base.Add(-4*time.Second), metrics)
	e.api.cfg.Store.SetNow(func() time.Time { return base })
	e.api.cfg.Now = func() time.Time { return base }

	summary := inspection.Summary{
		Schema:     inspection.SchemaVersion,
		NodeID:     "node-alpha",
		ObservedAt: base.Add(-2 * time.Hour),
		Checks: []inspection.Check{
			{ID: "pkg.security", Status: inspection.StatusFail, Value: new(2.0), Unit: "count"},
			{ID: "sec.fail2ban", Status: inspection.StatusPass, Value: new(1.0), Unit: "state"},
		},
	}
	if _, err := e.store.ImportInspections(context.Background(), []inspection.Summary{summary}, "daily", false); err != nil {
		t.Fatalf("import: %v", err)
	}

	session := e.login(t)
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/overview")
	req.AddCookie(session.cookie)
	resp, body := e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview: %d", resp.StatusCode)
	}
	var payload struct {
		Now   time.Time `json:"now"`
		Nodes []struct {
			NodeID string `json:"node_id"`
			State  string `json:"state"`
			Latest *struct {
				CPUPct       *float64 `json:"cpu_pct"`
				MemUsedPct   *float64 `json:"mem_used_pct"`
				DiskWorstPct *float64 `json:"disk_worst_pct"`
				Load1        *float64 `json:"load1"`
			} `json:"latest"`
			Inspection *struct {
				Total   int `json:"total"`
				Pass    int `json:"pass"`
				Fail    int `json:"fail"`
				Unknown int `json:"unknown"`
			} `json:"inspection"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Nodes) != 1 {
		t.Fatalf("nodes: %d", len(payload.Nodes))
	}
	node := payload.Nodes[0]
	if node.State != storage.StateFresh {
		t.Errorf("state: %s", node.State)
	}
	if node.Latest == nil || node.Latest.CPUPct == nil || *node.Latest.CPUPct != 25 {
		t.Errorf("cpu: %+v", node.Latest)
	}
	if node.Latest.MemUsedPct == nil || *node.Latest.MemUsedPct != 25 {
		t.Errorf("mem: %+v", node.Latest.MemUsedPct)
	}
	if node.Latest.DiskWorstPct == nil || *node.Latest.DiskWorstPct != 42 {
		t.Errorf("disk: %+v", node.Latest.DiskWorstPct)
	}
	if node.Inspection == nil || node.Inspection.Total != 2 || node.Inspection.Fail != 1 {
		t.Errorf("inspection: %+v", node.Inspection)
	}
}

func TestLatestCarriesSameStateAsList(t *testing.T) {
	e := newTestEnv(t)
	base := time.Unix(1768464000, 0).UTC()
	seedSample(t, e, "node-alpha", base.Add(-80*time.Second), base.Add(-80*time.Second), nil)
	e.api.cfg.Store.SetNow(func() time.Time { return base })
	e.api.cfg.Now = func() time.Time { return base }

	session := e.login(t)
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/latest?node=node-alpha")
	req.AddCookie(session.cookie)
	resp, body := e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("latest: %d", resp.StatusCode)
	}
	var payload struct {
		State       string `json:"state"`
		Stale       bool   `json:"stale"`
		ObservedAge int64  `json:"observed_age_secs"`
		ReceivedAge int64  `json:"received_age_secs"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.State != storage.StateStale || !payload.Stale || payload.ObservedAge != 80 {
		t.Fatalf("latest state: %+v", payload)
	}
}

func TestInspectionReadEndpoints(t *testing.T) {
	e := newTestEnv(t)
	base := time.Unix(1768464000, 0).UTC()
	summary := inspection.Summary{
		Schema:     inspection.SchemaVersion,
		NodeID:     "node-alpha",
		ObservedAt: base,
		Checks: []inspection.Check{
			{ID: "img.outdated", Status: inspection.StatusUnknown},
			{ID: "time.drift", Status: inspection.StatusFail, Value: new(-3.0), Unit: "seconds"},
		},
	}
	if _, err := e.store.ImportInspections(context.Background(), []inspection.Summary{summary}, "daily", false); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated access is refused, like every other read.
	if resp, _ := e.do(t, mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/inspections")); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth list: %d", resp.StatusCode)
	}

	session := e.login(t)
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/inspections?node=node-alpha")
	req.AddCookie(session.cookie)
	resp, body := e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d", resp.StatusCode)
	}
	var listing struct {
		Note        string `json:"note"`
		Inspections []struct {
			ID       int64   `json:"id"`
			Total    int     `json:"total"`
			Coverage float64 `json:"coverage_pct"`
		} `json:"inspections"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		t.Fatal(err)
	}
	if len(listing.Inspections) != 1 || listing.Inspections[0].Total != 2 {
		t.Fatalf("listing: %+v", listing)
	}
	if listing.Note == "" {
		t.Error("response must state the digest is not a full inspection")
	}

	id := listing.Inspections[0].ID
	req = mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/inspections/"+strconv.FormatInt(id, 10))
	req.AddCookie(session.cookie)
	resp, body = e.do(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail: %d", resp.StatusCode)
	}
	var detail struct {
		Inspection struct {
			Checks []inspection.Check `json:"checks"`
		} `json:"inspection"`
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Inspection.Checks) != 2 {
		t.Fatalf("checks: %+v", detail.Inspection.Checks)
	}

	req = mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/inspections/999999")
	req.AddCookie(session.cookie)
	if resp, _ := e.do(t, req); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing: %d", resp.StatusCode)
	}
}
