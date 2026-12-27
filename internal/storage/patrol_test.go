package storage

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func patrolTime(t *testing.T, text string) protocol.ZTime {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.ZTime{Time: parsed}
}

func patrolReport(t *testing.T, nodeID, sampleID, at string, fast bool) *protocol.Report {
	t.Helper()
	observed, err := time.Parse("2006-01-02T15:04:05Z", at)
	if err != nil {
		t.Fatal(err)
	}
	report := sampleReport(nodeID, time.Now().UTC())
	report.SampleID = sampleID
	if fast {
		report.Patrol = &protocol.Patrol{Fast: &protocol.PatrolFast{
			ObservedAt:  patrolTime(t, at),
			Docker:      "ok",
			FailedUnits: intPtr(0),
		}}
	} else {
		report.Patrol = &protocol.Patrol{Daily: &protocol.PatrolDaily{
			ObservedAt: patrolTime(t, at),
			Manager:    "apt",
			IndexState: "ok",
		}}
	}
	_ = observed
	return report
}

func intPtr(v int) *int { return &v }

func ingestPatrol(t *testing.T, s *Store, report *protocol.Report, nonce string, at time.Time) IngestResult {
	t.Helper()
	result, err := s.Ingest(context.Background(), report.NodeID, nonce, at.Add(5*time.Minute), at, report)
	if err != nil {
		t.Fatalf("ingest %s: %v", nonce, err)
	}
	return result
}

func readFastObserved(t *testing.T, s *Store, nodeID string) string {
	t.Helper()
	snapshot, err := s.PatrolFor(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Fast == nil {
		return ""
	}
	var payload struct {
		ObservedAt string `json:"observed_at"`
	}
	if err := json.Unmarshal(snapshot.Fast, &payload); err != nil {
		t.Fatalf("stored fast payload: %v", err)
	}
	return payload.ObservedAt
}

func TestPatrolKeepsNewestObservationPerKind(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	if err := s.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}

	ingestPatrol(t, s, patrolReport(t, "node-alpha", "11111111111111111111111111111111", "2026-01-01T02:00:00Z", true), "nonce-new", now)
	if got := readFastObserved(t, s, "node-alpha"); got != "2026-01-01T02:00:00Z" {
		t.Fatalf("newest not stored: %q", got)
	}

	// A delayed packet carrying an older snapshot must not roll the view back.
	ingestPatrol(t, s, patrolReport(t, "node-alpha", "22222222222222222222222222222222", "2026-01-01T01:00:00Z", true), "nonce-old", now)
	if got := readFastObserved(t, s, "node-alpha"); got != "2026-01-01T02:00:00Z" {
		t.Fatalf("older snapshot overwrote newer: %q", got)
	}

	// A newer one does replace it.
	ingestPatrol(t, s, patrolReport(t, "node-alpha", "33333333333333333333333333333333", "2026-01-01T03:00:00Z", true), "nonce-newer", now)
	if got := readFastObserved(t, s, "node-alpha"); got != "2026-01-01T03:00:00Z" {
		t.Fatalf("newer snapshot not stored: %q", got)
	}
}

// The two kinds are independent: a fresh fast section must not be blocked by,
// nor update, a stale daily one.
func TestPatrolKindsAreIndependent(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	if err := s.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	ingestPatrol(t, s, patrolReport(t, "node-alpha", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2026-01-01T05:00:00Z", false), "nonce-daily", now)
	ingestPatrol(t, s, patrolReport(t, "node-alpha", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2026-01-01T00:00:00Z", true), "nonce-fast", now)

	snapshot, err := s.PatrolFor(context.Background(), "node-alpha")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Daily == nil || snapshot.Fast == nil {
		t.Fatalf("both kinds expected: %+v", snapshot)
	}
	if got := readFastObserved(t, s, "node-alpha"); got != "2026-01-01T00:00:00Z" {
		t.Fatalf("fast observed: %q", got)
	}
}

func TestPatrolAbsentWhenNotSent(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	if err := s.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	ingestPatrol(t, s, sampleReport("node-alpha", now), "nonce-plain", now)

	snapshot, err := s.PatrolFor(context.Background(), "node-alpha")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Fast != nil || snapshot.Daily != nil {
		t.Fatalf("patrol must stay absent: %+v", snapshot)
	}
	// A legacy node still appears in the fleet-wide list, with null sections.
	all, err := s.PatrolLatest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].NodeID != "node-alpha" || all[0].Fast != nil || all[0].Daily != nil {
		t.Fatalf("fleet list: %+v", all)
	}
}

// A retry of the same report (fresh nonce, same sample) is stored once and
// must not rewrite the snapshot.
func TestPatrolUnchangedOnDuplicateDelivery(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	if err := s.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	report := patrolReport(t, "node-alpha", "cccccccccccccccccccccccccccccccc", "2026-01-01T04:00:00Z", true)
	ingestPatrol(t, s, report, "nonce-first", now)
	before := readFastObserved(t, s, "node-alpha")

	ingestPatrol(t, s, report, "nonce-retry", now)
	if after := readFastObserved(t, s, "node-alpha"); after != before {
		t.Fatalf("duplicate changed the snapshot: %q -> %q", before, after)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM samples WHERE node_id = ?`, "node-alpha"); n != 1 {
		t.Fatalf("samples: %d", n)
	}
}

// Upgrading a v2 database must keep samples and inspections, and add the
// patrol table in place.
func TestMigrationAddsPatrolTableWithoutDataLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helios.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := store.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	ingestPatrol(t, store, sampleReport("node-alpha", now), "nonce-v3", now)
	// Simulate a database written by the previous build: none of the later
	// tables exist and the recorded schema stops at 2.
	for _, statement := range []string{
		`DROP TABLE patrol_latest`,
		`DROP TABLE security_latest`,
		`DELETE FROM schema_migrations WHERE version IN (3, 4)`,
	} {
		if _, err := store.DB().Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if n := countRows(t, reopened, `SELECT COUNT(*) FROM samples`); n != 1 {
		t.Fatalf("samples lost on upgrade: %d", n)
	}
	if n := countRows(t, reopened, `SELECT COUNT(*) FROM schema_migrations WHERE version = 3`); n != 1 {
		t.Fatalf("v3 migration not recorded")
	}
	if n := countRows(t, reopened, `SELECT COUNT(*) FROM schema_migrations WHERE version = 4`); n != 1 {
		t.Fatalf("v4 migration not recorded")
	}
	if _, err := reopened.PatrolFor(context.Background(), "node-alpha"); err != nil {
		t.Fatalf("patrol table missing after upgrade: %v", err)
	}
}
