package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// The local summary is what an operator sees over one SSH call. It must be
// read-only, contain the newest host values, and never print an address.
func TestPatrolSummaryCommand(t *testing.T) {
	path := t.TempDir() + "/helios.db"
	store, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.RegisterNode(ctx, "node-alpha", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	count := 1
	report := &protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     "node-alpha",
		SampleID:   strings.Repeat("a", 32),
		ObservedAt: now,
		Collector:  "0.3.0",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 9.5, Available: true},
		},
		Patrol: &protocol.Patrol{Security: &protocol.PatrolSecurity{
			ObservedAt:     protocol.ZTime{Time: now.Truncate(time.Second)},
			Status:         "complete",
			Firewall:       "active",
			FirewallSource: "ufw-service",
			Sources: []protocol.SecuritySource{
				{Name: "fail2ban:sshd", Status: "complete", Count: &count, IPs: []string{"192.0.2.23"}},
			},
		}},
	}
	if _, err := store.Ingest(ctx, "node-alpha", "nonce-summary-1", now.Add(time.Minute), now, report); err != nil {
		t.Fatal(err)
	}
	store.Close()

	var out bytes.Buffer
	if err := writePatrolSummary(&out, path); err != nil {
		t.Fatalf("summary: %v", err)
	}
	text := out.String()
	if strings.Contains(text, "192.0.2.23") || strings.Contains(text, `"ips"`) {
		t.Fatalf("summary leaked an address: %s", text)
	}

	var summary storage.Summary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("summary is not valid JSON: %v\n%s", err, text)
	}
	if len(summary.Nodes) != 1 {
		t.Fatalf("nodes: %d", len(summary.Nodes))
	}
	node := summary.Nodes[0]
	if node.NodeID != "node-alpha" || node.State != storage.StateFresh {
		t.Fatalf("node: %+v", node)
	}
	if node.Security == nil || node.Security.Status != "complete" {
		t.Fatalf("security: %+v", node.Security)
	}
	if node.UniqueBanned == nil || *node.UniqueBanned != 1 {
		t.Fatalf("unique_banned: %v", node.UniqueBanned)
	}
	if node.Latest == nil || node.Latest.CPUPercent == nil || *node.Latest.CPUPercent != 9.5 {
		t.Fatalf("latest cpu: %+v", node.Latest)
	}

	// Read-only: the schema version count must not change.
	reader, err := storage.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var migrations int
	if err := reader.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&migrations); err != nil {
		t.Fatal(err)
	}
	if migrations != 4 {
		t.Fatalf("summary changed the schema: %d migrations", migrations)
	}
}
