package storage

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func securityAt(t *testing.T, text string) protocol.ZTime {
	t.Helper()
	parsed, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.ZTime{Time: parsed}
}

func securitySection(t *testing.T, at string, status string, ips ...string) *protocol.PatrolSecurity {
	t.Helper()
	count := len(ips)
	return &protocol.PatrolSecurity{
		ObservedAt:     securityAt(t, at),
		Status:         status,
		Firewall:       "active",
		FirewallSource: "ufw-service",
		Sources: []protocol.SecuritySource{
			{Name: "fail2ban:sshd", Status: status, Count: &count, IPs: ips},
		},
	}
}

func securityReport(t *testing.T, nodeID, sampleID string, observed time.Time, section *protocol.PatrolSecurity) *protocol.Report {
	t.Helper()
	report := sampleReport(nodeID, observed)
	report.SampleID = sampleID
	report.Patrol = &protocol.Patrol{Security: section}
	return report
}

func TestSecurityKeepsNewestAndStaysSeparate(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.RegisterNode(ctx, "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	newer := securityReport(t, "node-alpha", "11111111111111111111111111111111", now,
		securitySection(t, "2026-01-01T02:00:00Z", "complete", "192.0.2.23"))
	ingestPatrol(t, s, newer, "nonce-sec-1", now)

	stored, found, err := s.SecurityLatest(ctx, "node-alpha")
	if err != nil || !found {
		t.Fatalf("stored: %v found=%v", err, found)
	}
	if stored.Status != "complete" {
		t.Fatalf("status: %s", stored.Status)
	}

	// An older observation arriving later must not replace the newer one.
	older := securityReport(t, "node-alpha", "22222222222222222222222222222222", now,
		securitySection(t, "2026-01-01T01:00:00Z", "complete", "198.51.100.1"))
	ingestPatrol(t, s, older, "nonce-sec-2", now)
	stored, _, err = s.SecurityLatest(ctx, "node-alpha")
	if err != nil {
		t.Fatal(err)
	}
	section, err := stored.Section()
	if err != nil {
		t.Fatal(err)
	}
	if section.ObservedAt.Format(time.RFC3339) != "2026-01-01T02:00:00Z" {
		t.Fatalf("older snapshot replaced the newer: %s", section.ObservedAt)
	}

	// Addresses live in security_latest only: never in patrol_latest, never in
	// the sample tables.
	if n := countRows(t, s, `SELECT COUNT(*) FROM patrol_latest`); n != 0 {
		t.Fatalf("patrol_latest rows: %d", n)
	}
	var metricDump string
	if err := s.DB().QueryRow(`SELECT group_concat(name || unit) FROM metrics`).Scan(&metricDump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(metricDump, "192.0.2.23") {
		t.Fatal("an address reached the metric table")
	}
	var sampleDump string
	if err := s.DB().QueryRow(`SELECT group_concat(sample_id || collector) FROM samples`).Scan(&sampleDump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sampleDump, "192.0.2.23") {
		t.Fatal("an address reached the sample table")
	}
}

func TestSecurityAbsentMeansUnknown(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.RegisterNode(ctx, "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ingestPatrol(t, s, sampleReport("node-alpha", now), "nonce-plain", now)

	if _, found, err := s.SecurityLatest(ctx, "node-alpha"); err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	all, err := s.SecurityLatestAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 0 {
		t.Fatalf("snapshots: %+v", all)
	}
	// The node is still listed by the console, because it exists elsewhere.
	known, err := s.KnownNodes(ctx)
	if err != nil || len(known) != 1 || known[0] != "node-alpha" {
		t.Fatalf("known nodes: %v %v", known, err)
	}
}

func TestKnownNodesIncludesSecurityOnlyNode(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	// No credential and no sample: only a snapshot would mention this node.
	report := securityReport(t, "node-ghost", "33333333333333333333333333333333", now,
		securitySection(t, "2026-01-01T00:00:00Z", "complete", "192.0.2.7"))
	ingestPatrol(t, s, report, "nonce-ghost", now)

	known, err := s.KnownNodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 1 || known[0] != "node-ghost" {
		t.Fatalf("known: %v", known)
	}
}

// The summary is read-only: it must work on an older database without adding
// a table, and it must never print an address.
func TestSummaryIsReadOnlyAndRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helios.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := writer.RegisterNode(ctx, "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := securityReport(t, "node-alpha", "44444444444444444444444444444444", now,
		securitySection(t, now.UTC().Format("2006-01-02T15:04:05Z"), "complete", "192.0.2.23", "2001:db8::9"))
	ingestPatrol(t, writer, report, "nonce-sum", now)
	writer.Close()

	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	summary, err := reader.PatrolSummary(ctx)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "192.0.2.23") || strings.Contains(text, "2001:db8::9") {
		t.Fatalf("summary leaks an address: %s", text)
	}
	if len(summary.Nodes) != 1 || summary.Nodes[0].UniqueBanned == nil || *summary.Nodes[0].UniqueBanned != 2 {
		t.Fatalf("summary nodes: %+v", summary.Nodes)
	}
	if summary.Nodes[0].Security == nil || summary.Nodes[0].Security.Status != "complete" {
		t.Fatalf("security missing: %+v", summary.Nodes[0])
	}
	if summary.Nodes[0].Latest == nil {
		t.Fatal("latest host values must be included")
	}

	// The read-only handle must refuse writes.
	if _, err := reader.DB().Exec(`CREATE TABLE should_not_exist (id INTEGER)`); err == nil {
		t.Fatal("read-only handle accepted a write")
	}
}

// Opening an older database read-only must not migrate it: the security table
// stays absent and the summary reports nulls instead of failing.
func TestSummaryDoesNotMigrate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helios.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := writer.RegisterNode(context.Background(), "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	ingestPatrol(t, writer, sampleReport("node-alpha", now), "nonce-old", now)
	for _, statement := range []string{
		`DROP TABLE security_latest`,
		`DELETE FROM schema_migrations WHERE version = 4`,
	} {
		if _, err := writer.DB().Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	writer.Close()

	reader, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var before int
	if err := reader.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	summary, err := reader.PatrolSummary(context.Background())
	if err != nil {
		t.Fatalf("summary on an old schema: %v", err)
	}
	if len(summary.Nodes) != 1 || summary.Nodes[0].Security != nil {
		t.Fatalf("expected null security: %+v", summary.Nodes)
	}
	var after int
	if err := reader.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("read-only open changed migrations: %d -> %d", before, after)
	}
	ok, err := reader.hasTable(context.Background(), "security_latest")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("read-only open created the security table")
	}
}

// Reading the exported file back with bufio keeps the helper honest if the
// format ever changes.
func TestSecuritySnapshotSectionDecodes(t *testing.T) {
	s := newStore(t)
	now := time.Now().UTC()
	ingestPatrol(t, s, securityReport(t, "node-alpha", "55555555555555555555555555555555", now,
		securitySection(t, "2026-01-01T00:00:00Z", "complete", "192.0.2.1")), "nonce-decode", now)
	snapshot, found, err := s.SecurityLatest(context.Background(), "node-alpha")
	if err != nil || !found {
		t.Fatalf("snapshot: %v %v", found, err)
	}
	section, err := snapshot.Section()
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(strings.NewReader(strings.Join(section.SortedAddresses(), "\n")))
	count := 0
	for scanner.Scan() {
		if scanner.Text() != "192.0.2.1" {
			t.Fatalf("line: %q", scanner.Text())
		}
		count++
	}
	if count != 1 {
		t.Fatalf("lines: %d", count)
	}
}
