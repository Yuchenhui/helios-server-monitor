package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

const importSummary = `{
  "schema": 1,
  "node_id": "node-alpha",
  "observed_at": "2026-12-26T02:00:00Z",
  "checks": [
    {"id": "pkg.security", "status": "fail", "value": 2, "unit": "count"},
    {"id": "backup.stale", "status": "pass", "value": 0, "unit": "count"},
    {"id": "img.critical_cve", "status": "unknown"}
  ]
}`

func tempStore(t *testing.T) *storage.Store {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "helios.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inspection.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestImportInspectionCLI(t *testing.T) {
	ctx := context.Background()
	store := tempStore(t)
	path := writeTemp(t, importSummary)

	result, err := importInspections(ctx, store, path, false)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if result.Inserted != 1 || result.Skipped != 0 {
		t.Fatalf("result: %+v", result)
	}
	list, err := store.Inspections(ctx, "node-alpha", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Total != 3 || list[0].Fail != 1 || list[0].Unknown != 1 {
		t.Fatalf("stored: %+v", list)
	}

	// A second run of the same file is a no-op, not a duplicate day.
	result, err = importInspections(ctx, store, path, false)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if result.Inserted != 0 || result.Skipped != 1 {
		t.Fatalf("re-import result: %+v", result)
	}
}

func TestImportInspectionDryRun(t *testing.T) {
	ctx := context.Background()
	store := tempStore(t)
	path := writeTemp(t, importSummary)

	result, err := importInspections(ctx, store, path, true)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if result.Inserted != 1 {
		t.Fatalf("dry run: %+v", result)
	}
	list, err := store.Inspections(ctx, "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("dry run persisted %d rows", len(list))
	}
}

func TestImportRejectsPrivateField(t *testing.T) {
	store := tempStore(t)
	path := writeTemp(t, `{
	  "schema": 1,
	  "node_id": "node-alpha",
	  "observed_at": "2026-12-26T02:00:00Z",
	  "hostname": "web-01.internal",
	  "checks": [{"id": "pkg.held", "status": "pass", "value": 0, "unit": "count"}]
	}`)
	if _, err := importInspections(context.Background(), store, path, false); err == nil {
		t.Fatal("summary with a hostname field was accepted")
	}
}

func TestImportRejectsMissingFile(t *testing.T) {
	store := tempStore(t)
	if _, err := importInspections(context.Background(), store, filepath.Join(t.TempDir(), "absent.json"), false); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestImportedObservationTimeIsPreserved(t *testing.T) {
	ctx := context.Background()
	store := tempStore(t)
	path := writeTemp(t, importSummary)

	store.SetNow(func() time.Time { return time.Unix(1790000000, 0).UTC() })
	if _, err := importInspections(ctx, store, path, false); err != nil {
		t.Fatal(err)
	}
	list, err := store.Inspections(ctx, "node-alpha", 5)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)
	if !list[0].ObservedAt.Equal(want) {
		t.Fatalf("observed_at: %v want %v", list[0].ObservedAt, want)
	}
	if !list[0].ImportedAt.Equal(time.Unix(1790000000, 0).UTC()) {
		t.Fatalf("imported_at: %v", list[0].ImportedAt)
	}
}
