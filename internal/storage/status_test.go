package storage

import (
	"context"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func at(base time.Time, offset time.Duration) time.Time { return base.Add(offset).UTC() }

// insertSample stores one report at an explicit observation and receive time.
func insertSample(t *testing.T, s *Store, nodeID string, observed, received time.Time, metrics []protocol.Metric) {
	t.Helper()
	if len(metrics) == 0 {
		metrics = []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 10, Available: true},
		}
	}
	rep := &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   sampleIDFor(observed),
		ObservedAt: observed.UTC(),
		Collector:  "test",
		Metrics:    metrics,
	}
	if _, err := s.Ingest(context.Background(), nodeID, "nonce-"+sampleIDFor(observed), received.Add(time.Minute), received, rep); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func sampleIDFor(observed time.Time) string {
	const digits = "0123456789abcdef"
	n := observed.UnixNano()
	out := make([]byte, 32)
	for i := range out {
		out[i] = digits[(n>>uint(4*(31-i)))&0xf]
	}
	return string(out)
}

func statusOf(t *testing.T, s *Store, nodeID string) NodeStatus {
	t.Helper()
	status, err := s.NodeStatus(context.Background(), nodeID)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return status
}

func TestStateLateWhenBacklogDeliveredJustNow(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	// Observation is 61s old but the report arrived moments ago.
	insertSample(t, store, "node-alpha", at(base, -61*time.Second), base, nil)
	store.SetNow(func() time.Time { return base })

	status := statusOf(t, store, "node-alpha")
	if status.State != StateLate {
		t.Fatalf("state %q, want late (received_age=%ds delay=%ds)", status.State, status.ReceivedAge, 61)
	}
	if !status.LateBackfill {
		t.Error("late_backfill flag not set")
	}
	if status.ReceivedAge != 0 || status.ObservedAge != 61 {
		t.Errorf("ages: received=%d observed=%d", status.ReceivedAge, status.ObservedAge)
	}
	if status.Stale {
		t.Error("late is not stale: the agent is alive and catching up")
	}
}

func TestStateBecomesStaleAfterSilence(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	insertSample(t, store, "node-alpha", at(base, -61*time.Second), base, nil)

	// Same record, 46 more seconds of silence: the receive age now dominates.
	store.SetNow(func() time.Time { return base.Add(46 * time.Second) })
	status := statusOf(t, store, "node-alpha")
	if status.State != StateStale {
		t.Fatalf("state %q, want stale after 46s of silence (received_age=%d)", status.State, status.ReceivedAge)
	}
	if !status.Stale {
		t.Error("stale flag not set")
	}
}

func TestBackfillDoesNotDisplaceNewerFreshRecord(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	// Fresh record first, then an old observation arrives late.
	insertSample(t, store, "node-alpha", at(base, -5*time.Second), at(base, -5*time.Second), nil)
	insertSample(t, store, "node-alpha", at(base, -300*time.Second), base, nil)
	store.SetNow(func() time.Time { return base })

	status := statusOf(t, store, "node-alpha")
	if status.State != StateFresh {
		t.Fatalf("state %q, want fresh from the newest observation", status.State)
	}
	if status.ObservedAge != 5 {
		t.Fatalf("status followed the backfill: observed_age=%d", status.ObservedAge)
	}
	if status.Samples != 2 {
		t.Fatalf("samples: %d", status.Samples)
	}
	if status.LateBackfill {
		t.Error("late_backfill describes the newest record, which was not late")
	}
}

func TestNeverReportedIsNeverNotStale(t *testing.T) {
	store := newStore(t)
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	status := statusOf(t, store, "node-alpha")
	if status.State != StateNever {
		t.Fatalf("state %q, want never", status.State)
	}
	if !status.LastObserved.IsZero() || status.Samples != 0 {
		t.Fatalf("never status carries data: %+v", status)
	}
	// Missing telemetry must not be summarised as a zero value.
	rows, err := store.Overviews(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Latest != nil {
		t.Fatalf("never-reported node produced values: %+v", rows)
	}
}

func TestFutureSkewedSampleDoesNotStayFresh(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	insertSample(t, store, "node-alpha", at(base, 120*time.Second), base, nil)
	store.SetNow(func() time.Time { return base })

	status := statusOf(t, store, "node-alpha")
	if status.State != StateStale {
		t.Fatalf("state %q, want stale for a sample two minutes in the future", status.State)
	}
	if !status.ClockSkew {
		t.Error("clock_skew not reported")
	}
	if status.ObservedAge != -120 {
		t.Errorf("observed age must stay signed, got %d", status.ObservedAge)
	}
}

func TestSmallSkewStaysFresh(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	insertSample(t, store, "node-alpha", at(base, 10*time.Second), base, nil)
	store.SetNow(func() time.Time { return base })
	if status := statusOf(t, store, "node-alpha"); status.State != StateFresh || status.ClockSkew {
		t.Fatalf("10s of skew penalised: %+v", status)
	}
}

func TestStatusesMatchLatestForEveryNode(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	for _, node := range []string{"node-alpha", "node-beta"} {
		if err := store.RegisterNode(context.Background(), node, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	insertSample(t, store, "node-alpha", at(base, -10*time.Second), at(base, -10*time.Second), nil)
	insertSample(t, store, "node-beta", at(base, -120*time.Second), at(base, -120*time.Second), nil)
	store.SetNow(func() time.Time { return base })

	list, err := store.NodeStatuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("statuses: %d", len(list))
	}
	byNode := map[string]NodeStatus{}
	for _, status := range list {
		byNode[status.NodeID] = status
	}
	if byNode["node-alpha"].State != StateFresh || byNode["node-beta"].State != StateStale {
		t.Fatalf("states: %+v", byNode)
	}
	for _, node := range []string{"node-alpha", "node-beta"} {
		detail := statusOf(t, store, node)
		if detail.State != byNode[node].State || detail.ObservedAge != byNode[node].ObservedAge {
			t.Errorf("%s: list %+v detail %+v", node, byNode[node], detail)
		}
	}
}

func TestOverviewFoldsKeyValues(t *testing.T) {
	store := newStore(t)
	base := time.Unix(1768464000, 0).UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	metrics := []protocol.Metric{
		{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 37.5, Available: true},
		{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "idle"}, Value: 62.5, Available: true},
		{Name: "mem.bytes", Unit: "bytes", Dims: map[string]string{"measure": "total"}, Value: 2048, Available: true},
		{Name: "mem.bytes", Unit: "bytes", Dims: map[string]string{"measure": "used"}, Value: 1024, Available: true},
		{Name: "disk.used.pct", Unit: "pct", Dims: map[string]string{"mount": "/"}, Value: 41, Available: true},
		{Name: "disk.used.pct", Unit: "pct", Dims: map[string]string{"mount": "/var"}, Value: 77, Available: true},
		{Name: "load.avg", Unit: "count", Dims: map[string]string{"window": "1"}, Value: 0.8, Available: true},
		{Name: "uptime.s", Unit: "seconds", Value: 5000, Available: true},
		{Name: "mem.bytes", Unit: "bytes", Dims: map[string]string{"measure": "swap_used"}, Value: 0, Available: false},
	}
	insertSample(t, store, "node-alpha", at(base, -3*time.Second), at(base, -3*time.Second), metrics)
	store.SetNow(func() time.Time { return base })

	rows, err := store.Overviews(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Latest == nil {
		t.Fatalf("overview: %+v", rows)
	}
	latest := rows[0].Latest
	if latest.CPUPercent == nil || *latest.CPUPercent != 37.5 {
		t.Errorf("cpu: %+v", latest.CPUPercent)
	}
	if latest.MemUsedPct == nil || *latest.MemUsedPct != 50 {
		t.Errorf("mem pct: %+v", latest.MemUsedPct)
	}
	if latest.DiskWorstPct == nil || *latest.DiskWorstPct != 77 {
		t.Errorf("worst disk: %+v", latest.DiskWorstPct)
	}
	if latest.Load1 == nil || *latest.Load1 != 0.8 {
		t.Errorf("load: %+v", latest.Load1)
	}
	if rows[0].State != StateFresh {
		t.Errorf("state: %s", rows[0].State)
	}
}

func TestStatusUnknownNode(t *testing.T) {
	store := newStore(t)
	if _, err := store.NodeStatus(context.Background(), "node-ghost"); err != ErrUnknownNode {
		t.Fatalf("err: %v", err)
	}
}
