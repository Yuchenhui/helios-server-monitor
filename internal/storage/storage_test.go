package storage

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "helios.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sampleReport(nodeID string, observed time.Time, metrics ...protocol.Metric) *protocol.Report {
	if len(metrics) == 0 {
		metrics = []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 12.5, Available: true},
			{Name: "uptime.s", Unit: "seconds", Value: 100, Available: true},
		}
	}
	return &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   "0123456789abcdef0123456789abcdef",
		ObservedAt: observed.UTC(),
		Collector:  "test",
		Metrics:    metrics,
	}
}

func countRows(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func TestIngestDeduplicatesAndRejectsReplays(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Unix(1768464000, 0).UTC()
	rep := sampleReport("node-alpha", now)

	res, err := s.Ingest(ctx, "node-alpha", "nonce-one", now.Add(5*time.Minute), now, rep)
	if err != nil || res != IngestAccepted {
		t.Fatalf("first ingest: %v %v", res, err)
	}
	res, err = s.Ingest(ctx, "node-alpha", "nonce-one", now.Add(5*time.Minute), now, rep)
	if err != nil || res != IngestReplay {
		t.Fatalf("replay: %v %v", res, err)
	}
	other := *rep
	other.SampleID = rep.SampleID
	res, err = s.Ingest(ctx, "node-alpha", "nonce-two", now.Add(5*time.Minute), now, &other)
	if err != nil || res != IngestDuplicate {
		t.Fatalf("duplicate sample: %v %v", res, err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM samples`); n != 1 {
		t.Fatalf("samples stored: %d", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM metrics`); n != 2 {
		t.Fatalf("metrics stored: %d", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM nonces`); n != 2 {
		t.Fatalf("nonces recorded: %d", n)
	}
}

func TestConcurrentIdenticalRequestsStoreOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Unix(1768464000, 0).UTC()
	rep := sampleReport("node-alpha", now)

	const workers = 8
	results := make([]IngestResult, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = s.Ingest(ctx, "node-alpha", "same-nonce", now.Add(5*time.Minute), now, rep)
		}(i)
	}
	wg.Wait()

	accepted, replayed := 0, 0
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		switch results[i] {
		case IngestAccepted:
			accepted++
		case IngestReplay:
			replayed++
		}
	}
	if accepted != 1 || replayed != workers-1 {
		t.Fatalf("accepted=%d replayed=%d", accepted, replayed)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM samples`); n != 1 {
		t.Fatalf("samples stored: %d", n)
	}
}

func TestFailedIngestDoesNotBurnNonce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Unix(1768464000, 0).UTC()
	rep := sampleReport("node-alpha", now)
	if _, err := s.DB().Exec(`CREATE TRIGGER fail_metric BEFORE INSERT ON metrics BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, "node-alpha", "nonce-once", now.Add(5*time.Minute), now, rep); err == nil {
		t.Fatal("ingest succeeded despite trigger")
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM samples`); n != 0 {
		t.Fatalf("sample survived rollback: %d", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM nonces`); n != 0 {
		t.Fatalf("nonce survived rollback: %d", n)
	}
	if _, err := s.DB().Exec(`DROP TRIGGER fail_metric`); err != nil {
		t.Fatal(err)
	}
	res, err := s.Ingest(ctx, "node-alpha", "nonce-once", now.Add(5*time.Minute), now, rep)
	if err != nil || res != IngestAccepted {
		t.Fatalf("retry after failure: %v %v", res, err)
	}
}

func TestRollupIsIdempotentAndCorrect(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	base := time.Unix(1768464000, 0).UTC().Truncate(time.Minute)
	values := []float64{10, 20, 30}
	for i, v := range values {
		rep := sampleReport("node-alpha", base.Add(time.Duration(i)*10*time.Second),
			protocol.Metric{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: v, Available: true})
		rep.SampleID = sampleID(i)
		if res, err := s.Ingest(ctx, "node-alpha", "n"+sampleID(i), base.Add(5*time.Minute), base, rep); err != nil || res != IngestAccepted {
			t.Fatalf("ingest %d: %v %v", i, res, err)
		}
	}
	now := base.Add(2 * time.Minute)
	s.SetNow(func() time.Time { return now })
	if err := s.Rollup(ctx, now); err != nil {
		t.Fatalf("rollup: %v", err)
	}
	before := readMinute(t, s, base.Add(-time.Hour), now)
	if err := s.Rollup(ctx, now); err != nil {
		t.Fatalf("second rollup: %v", err)
	}
	after := readMinute(t, s, base.Add(-time.Hour), now)
	if len(before) != 1 || len(after) != 1 {
		t.Fatalf("buckets before=%d after=%d", len(before), len(after))
	}
	if before[0] != after[0] {
		t.Fatalf("rollup drift: %+v vs %+v", before[0], after[0])
	}
	if before[0].Min != 10 || before[0].Max != 30 || before[0].Avg != 20 || before[0].Count != 3 {
		t.Fatalf("aggregate: %+v", before[0])
	}
}

func sampleID(i int) string {
	const digits = "0123456789abcdef"
	return string([]byte{
		'0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', digits[i],
		'0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', '0', digits[i],
	})
}

func readMinute(t *testing.T, s *Store, from, to time.Time) []Point {
	t.Helper()
	rows, err := s.DB().Query(
		`SELECT bucket, min, avg, max, count FROM rollup_minute
		 WHERE node_id = 'node-alpha' AND metric_key = 'cpu.pct|mode=total' AND bucket >= ? AND bucket < ?
		 ORDER BY bucket`, from.Unix(), to.Unix())
	if err != nil {
		t.Fatalf("read minute: %v", err)
	}
	defer rows.Close()
	var points []Point
	for rows.Next() {
		var p Point
		var bucket int64
		if err := rows.Scan(&bucket, &p.Min, &p.Avg, &p.Max, &p.Count); err != nil {
			t.Fatalf("scan: %v", err)
		}
		p.At = time.Unix(bucket, 0).UTC()
		points = append(points, p)
	}
	return points
}

func TestRetentionPrunesOnlyAfterRollup(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	s.SetRetention(Retention{Raw: 48 * time.Hour, Minute: 30 * 24 * time.Hour, Hour: 365 * 24 * time.Hour})
	base := time.Unix(1768464000, 0).UTC().Truncate(time.Minute)
	old := base.Add(-47 * time.Hour)
	s.SetNow(func() time.Time { return base })

	rep := sampleReport("node-alpha", old)
	rep.SampleID = sampleID(1)
	if res, err := s.Ingest(ctx, "node-alpha", "nonce-old", old.Add(5*time.Minute), base, rep); err != nil || res != IngestAccepted {
		t.Fatalf("ingest: %v %v", res, err)
	}

	// Pruning before any rollup must not remove the only copy.
	stats, err := s.Prune(ctx, base)
	if err != nil {
		t.Fatalf("early prune: %v", err)
	}
	if stats.RawSamples != 0 || countRows(t, s, `SELECT COUNT(*) FROM samples`) != 1 {
		t.Fatalf("raw pruned before rollup: %+v", stats)
	}

	if err := s.Rollup(ctx, base); err != nil {
		t.Fatalf("rollup: %v", err)
	}
	later := base.Add(2 * time.Hour)
	s.SetNow(func() time.Time { return later })
	stats, err = s.Prune(ctx, later)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if stats.RawSamples != 1 {
		t.Fatalf("raw samples pruned: %+v", stats)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM metrics`); n != 0 {
		t.Fatalf("metrics outlived their samples: %d", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM rollup_minute`); n == 0 {
		t.Fatal("minute rollup lost")
	}
	series, err := s.Series(ctx, "node-alpha", "cpu.pct|mode=total", old.Add(-time.Minute), old.Add(time.Minute))
	if err != nil {
		t.Fatalf("series: %v", err)
	}
	if series.Source != "rollup_minute" || len(series.Points) != 1 {
		t.Fatalf("post-prune series: source=%s points=%d", series.Source, len(series.Points))
	}
}

func TestSeriesResolutionAndGaps(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	base := time.Unix(1768464000, 0).UTC().Truncate(time.Minute)
	s.SetNow(func() time.Time { return base.Add(time.Hour) })
	for i, available := range []bool{true, false, true} {
		rep := sampleReport("node-alpha", base.Add(time.Duration(i)*15*time.Second),
			protocol.Metric{Name: "mem.used", Unit: "bytes", Dims: map[string]string{"measure": "used"}, Value: float64(100 * (i + 1)), Available: available})
		rep.SampleID = sampleID(i)
		if _, err := s.Ingest(ctx, "node-alpha", "gap"+sampleID(i), base.Add(5*time.Minute), base, rep); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	series, err := s.Series(ctx, "node-alpha", "mem.used|measure=used", base.Add(-time.Hour), base.Add(time.Hour))
	if err != nil {
		t.Fatalf("series: %v", err)
	}
	if series.Source != "raw" || len(series.Points) != 3 {
		t.Fatalf("raw series: source=%s points=%d", series.Source, len(series.Points))
	}
	for i, p := range series.Points {
		if i == 1 && !p.Missing {
			t.Errorf("unavailable sample rendered as a value: %+v", p)
		}
		if i != 1 && p.Missing {
			t.Errorf("available sample marked missing: %+v", p)
		}
	}
}

func TestNodesAndMetricsListing(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Unix(1768464000, 0).UTC()
	if err := s.RegisterNode(ctx, "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterNode(ctx, "node-beta", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	rep := sampleReport("node-alpha", now)
	if _, err := s.Ingest(ctx, "node-alpha", "n1", now.Add(time.Minute), now, rep); err != nil {
		t.Fatal(err)
	}
	nodes, err := s.Nodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].NodeID != "node-alpha" || nodes[0].Samples != 1 || nodes[1].Samples != 0 {
		t.Fatalf("nodes: %+v", nodes)
	}
	metrics, err := s.Metrics(ctx, "node-alpha")
	if err != nil {
		t.Fatal(err)
	}
	if len(metrics) != 2 {
		t.Fatalf("metrics: %+v", metrics)
	}
	if _, err := s.NodeKey(ctx, "node-beta"); err != nil {
		t.Fatalf("node key: %v", err)
	}
	if err := s.RevokeNode(ctx, "node-beta"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NodeKey(ctx, "node-beta"); err == nil {
		t.Fatal("revoked key still readable")
	}
}
