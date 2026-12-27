package storage

// Scale and correctness for the fleet overview query. The regression this
// guards against is a query that ran the newest-sample lookup once per row of
// history: correct, but quadratic on a real database.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// seedLarge inserts count samples per node with the given metric names, in one
// transaction, so the fixture stays fast enough to run as a test.
func seedLarge(t *testing.T, s *Store, nodes []string, perNode int, metricNames [][2]string) {
	t.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	insertSample, err := tx.Prepare(`INSERT INTO samples (node_id, sample_id, observed_at, received_at, collector, schema) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	defer insertSample.Close()
	insertMetric, err := tx.Prepare(`INSERT INTO metrics (sample_row, name, unit, dims, metric_key, value, available) VALUES (?, ?, ?, ?, ?, ?, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	defer insertMetric.Close()

	base := time.Now().UTC().Add(-time.Duration(perNode) * 15 * time.Second).Truncate(time.Second)
	for _, nodeID := range nodes {
		for i := range perNode {
			observed := base.Add(time.Duration(i) * 15 * time.Second).Unix()
			sampleID := fmt.Sprintf("%s%027d", nodeID[len(nodeID)-1:], i)
			res, err := insertSample.Exec(nodeID, sampleID, observed, observed, "0.3.0", protocol.SchemaVersion)
			if err != nil {
				t.Fatal(err)
			}
			row, err := res.LastInsertId()
			if err != nil {
				t.Fatal(err)
			}
			for _, metric := range metricNames {
				if _, err := insertMetric.Exec(row, metric[0], metric[1], `{"mode":"total"}`, metric[0]+"|mode=total", float64(i%100)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// overviewMetrics mirrors the shape of a real sample closely enough that the
// query selects from it and the table reaches a realistic size.
var overviewMetrics = [][2]string{
	{"cpu.pct", "pct"},
	{"mem.bytes", "bytes"},
	{"mem.bytes", "bytes"},
	{"disk.used.pct", "pct"},
	{"load.avg", "count"},
	{"load.avg", "count"},
	{"load.avg", "count"},
	{"uptime.s", "seconds"},
	{"net.rx", "bytes_per_second"},
	{"net.tx", "bytes_per_second"},
	{"net.tcp", "count"},
	{"service.state", "state"},
	{"service.state", "state"},
	{"service.latency", "milliseconds"},
	{"disk.io", "bytes_per_second"},
	{"disk.io", "bytes_per_second"},
	{"disk.bytes", "bytes"},
	{"disk.bytes", "bytes"},
	{"disk.inodes", "count"},
	{"psi.avg", "pct"},
	{"psi.avg", "pct"},
	{"psi.avg", "pct"},
	{"net.drops", "count"},
	{"net.drops", "count"},
	{"cgroup.mem", "bytes"},
	{"cgroup.cpu", "seconds"},
	{"cpu.pct", "pct"},
	{"cpu.pct", "pct"},
	{"mem.used", "bytes"},
	{"disk.used.pct", "pct"},
}

func TestOverviewsScaleAndNewestWins(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	nodes := []string{"node-alpha", "node-bravo", "node-charlie", "node-delta", "node-echo", "node-foxtrot"}
	const perNode = 1050 // 6 x 1050 x 30 metrics ~= a 19 MB database
	seedLarge(t, s, nodes, perNode, overviewMetrics)

	// A backfilled sample: older observation, much larger row id. It must not
	// become the "latest" of its node.
	old := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Second)
	backfill := &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     "node-alpha",
		SampleID:   "ffffffffffffffffffffffffffffffff",
		ObservedAt: old,
		Collector:  "0.3.0",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 99, Available: true},
		},
	}
	if _, err := s.Ingest(ctx, "node-alpha", "nonce-backfill", time.Now().Add(time.Minute), time.Now().UTC(), backfill); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	overviews, err := s.Overviews(ctx)
	if err != nil {
		t.Fatalf("overviews: %v", err)
	}
	elapsed := time.Since(started)
	t.Logf("Overviews over %d nodes x %d samples: %s", len(nodes), perNode, elapsed)

	if len(overviews) != len(nodes) {
		t.Fatalf("rows: %d", len(overviews))
	}
	for _, row := range overviews {
		if row.Latest == nil || row.Latest.CPUPercent == nil {
			t.Fatalf("%s: missing latest values", row.NodeID)
		}
		if row.NodeID == "node-alpha" && *row.Latest.CPUPercent == 99 {
			t.Fatal("a backfilled older sample became the latest view")
		}
	}
	// The budget is deliberately generous: it catches the quadratic shape
	// (seconds to minutes on a few thousand samples) without being a timing
	// assertion on a shared machine.
	if elapsed > 5*time.Second {
		t.Fatalf("Overviews took %s, which points at a per-row subquery", elapsed)
	}
}

func TestLatestValuesSameSecondTieUsesLargerRow(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	observed := time.Now().UTC().Truncate(time.Second)
	if _, err := s.DB().Exec(`INSERT INTO samples (node_id, sample_id, observed_at, received_at, collector, schema) VALUES ('node-alpha', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, ?, '0.3.0', 1)`,
		observed.Unix(), observed.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO samples (node_id, sample_id, observed_at, received_at, collector, schema) VALUES ('node-alpha', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', ?, ?, '0.3.0', 1)`,
		observed.Unix(), observed.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO metrics (sample_row, name, unit, dims, metric_key, value, available)
		SELECT id, 'cpu.pct', 'pct', '{"mode":"total"}', 'cpu.pct|mode=total', 10, 1 FROM samples WHERE sample_id LIKE 'aaaa%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO metrics (sample_row, name, unit, dims, metric_key, value, available)
		SELECT id, 'cpu.pct', 'pct', '{"mode":"total"}', 'cpu.pct|mode=total', 42, 1 FROM samples WHERE sample_id LIKE 'bbbb%'`); err != nil {
		t.Fatal(err)
	}

	values, err := s.latestValues(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := values["node-alpha"]
	if got == nil || got.CPUPercent == nil || *got.CPUPercent != 42 {
		t.Fatalf("same-second tie must use the larger id: %+v", got)
	}
}

func TestLatestValuesIgnoresUnavailableMetrics(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	observed := time.Now().UTC().Truncate(time.Second)
	if _, err := s.DB().Exec(`INSERT INTO samples (node_id, sample_id, observed_at, received_at, collector, schema) VALUES ('node-alpha', 'cccccccccccccccccccccccccccccccc', ?, ?, '0.3.0', 1)`,
		observed.Unix(), observed.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO metrics (sample_row, name, unit, dims, metric_key, value, available)
		SELECT id, 'cpu.pct', 'pct', '{"mode":"total"}', 'cpu.pct|mode=total', 77, 0 FROM samples`); err != nil {
		t.Fatal(err)
	}
	values, err := s.latestValues(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := values["node-alpha"]; got != nil && got.CPUPercent != nil {
		t.Fatalf("an unavailable metric became a value: %v", *got.CPUPercent)
	}
}
