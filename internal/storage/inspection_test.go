package storage

import (
	"context"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/inspection"
)

func summaryFor(nodeID string, observed time.Time, checks ...inspection.Check) inspection.Summary {
	return inspection.Summary{
		Schema:     inspection.SchemaVersion,
		NodeID:     nodeID,
		ObservedAt: observed.UTC(),
		Checks:     checks,
	}
}

func TestImportIsIdempotentPerObservation(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	observed := time.Unix(1768464000, 0).UTC()
	summary := summaryFor("node-alpha", observed,
		inspection.Check{ID: "pkg.security", Status: inspection.StatusFail, Value: new(3.0), Unit: "count"},
		inspection.Check{ID: "sec.fail2ban", Status: inspection.StatusPass, Value: new(1.0), Unit: "state"},
	)

	result, err := store.ImportInspections(ctx, []inspection.Summary{summary}, "daily", false)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if result.Inserted != 1 || result.Skipped != 0 {
		t.Fatalf("first import: %+v", result)
	}

	// Re-importing the same day must not duplicate or rewrite evidence.
	result, err = store.ImportInspections(ctx, []inspection.Summary{summary}, "daily", false)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if result.Inserted != 0 || result.Skipped != 1 {
		t.Fatalf("second import: %+v", result)
	}
	if n := countRows(t, store, `SELECT COUNT(*) FROM inspections`); n != 1 {
		t.Fatalf("inspections: %d", n)
	}
	if n := countRows(t, store, `SELECT COUNT(*) FROM inspection_checks`); n != 2 {
		t.Fatalf("checks: %d", n)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	summary := summaryFor("node-alpha", time.Unix(1768464000, 0).UTC(),
		inspection.Check{ID: "pkg.held", Status: inspection.StatusPass, Value: new(0.0), Unit: "count"})

	result, err := store.ImportInspections(ctx, []inspection.Summary{summary}, "daily", true)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if result.Inserted != 1 {
		t.Fatalf("dry run result: %+v", result)
	}
	if n := countRows(t, store, `SELECT COUNT(*) FROM inspections`); n != 0 {
		t.Fatalf("dry run wrote rows: %d", n)
	}
}

func TestImportRejectsInvalidSummaryBeforeWriting(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	good := summaryFor("node-alpha", time.Unix(1768464000, 0).UTC(),
		inspection.Check{ID: "pkg.held", Status: inspection.StatusPass, Value: new(0.0), Unit: "count"})
	bad := summaryFor("node-alpha", time.Unix(1768464060, 0).UTC(),
		inspection.Check{ID: "not-a-check", Status: inspection.StatusPass, Value: new(0.0), Unit: "count"})

	if _, err := store.ImportInspections(ctx, []inspection.Summary{good, bad}, "daily", false); err == nil {
		t.Fatal("invalid summary accepted")
	}
	// The batch is transactional: nothing from the good record survives.
	if n := countRows(t, store, `SELECT COUNT(*) FROM inspections`); n != 0 {
		t.Fatalf("partial import stored %d rows", n)
	}
}

func TestInspectionOnlyNodeAppearsInFleet(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	summary := summaryFor("node-charlie", time.Unix(1768464000, 0).UTC(),
		inspection.Check{ID: "pkg.held", Status: inspection.StatusPass, Value: new(0.0), Unit: "count"})
	if _, err := store.ImportInspections(ctx, []inspection.Summary{summary}, "daily", false); err != nil {
		t.Fatal(err)
	}

	statuses, err := store.NodeStatuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 1 || statuses[0].NodeID != "node-charlie" {
		t.Fatalf("statuses: %+v", statuses)
	}
	if statuses[0].State != StateNever {
		t.Fatalf("telemetry state for an inspection-only node: %s", statuses[0].State)
	}
	rows, err := store.Overviews(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Latest != nil {
		t.Fatalf("overview: %+v", rows)
	}
	latest, err := store.LatestInspections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if latest["node-charlie"].Total != 1 {
		t.Fatalf("inspection missing from fleet view: %+v", latest)
	}
}

func TestInspectionQueriesAndCoverage(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	day1 := time.Unix(1768464000, 0).UTC()
	day2 := day1.Add(24 * time.Hour)
	for _, observed := range []time.Time{day1, day2} {
		summary := summaryFor("node-alpha", observed,
			inspection.Check{ID: "pkg.security", Status: inspection.StatusPass, Value: new(0.0), Unit: "count"},
			inspection.Check{ID: "img.outdated", Status: inspection.StatusUnknown},
			inspection.Check{ID: "time.drift", Status: inspection.StatusFail, Value: new(-2.5), Unit: "seconds"},
		)
		if _, err := store.ImportInspections(ctx, []inspection.Summary{summary}, "daily", false); err != nil {
			t.Fatal(err)
		}
	}

	list, err := store.Inspections(ctx, "node-alpha", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("list: %d", len(list))
	}
	if !list[0].ObservedAt.Equal(day2) {
		t.Fatalf("order: newest first expected, got %v", list[0].ObservedAt)
	}
	totals := list[0]
	if totals.Total != 3 || totals.Pass != 1 || totals.Fail != 1 || totals.Unknown != 1 {
		t.Fatalf("totals: %+v", totals)
	}
	// Coverage states the share of the permitted vocabulary, so a three-check
	// digest is never read as a complete inspection.
	if want := float64(3) / float64(len(inspection.CheckIDs())) * 100; totals.Coverage < want-0.01 || totals.Coverage > want+0.01 {
		t.Fatalf("coverage %v want %v", totals.Coverage, want)
	}

	record, err := store.Inspection(ctx, list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Checks) != 3 {
		t.Fatalf("checks: %d", len(record.Checks))
	}
	var drift inspection.Check
	for _, check := range record.Checks {
		if check.ID == "time.drift" {
			drift = check
		}
	}
	if drift.Value == nil || *drift.Value != -2.5 || drift.Unit != "seconds" {
		t.Fatalf("drift check: %+v", drift)
	}

	latest, err := store.LatestInspections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if latest["node-alpha"].ObservedAt != day2.UTC() && !latest["node-alpha"].ObservedAt.Equal(day2) {
		t.Fatalf("latest: %v", latest["node-alpha"].ObservedAt)
	}

	if _, err := store.Inspection(ctx, 9999); err != ErrNoInspection {
		t.Fatalf("missing inspection: %v", err)
	}
}
