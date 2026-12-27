package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// newSecurityEnv builds a console with an explicit security allowlist.
func newSecurityEnv(t *testing.T, enabled ...string) (*testEnv, map[string][]byte) {
	t.Helper()
	store, err := storage.Open(t.TempDir() + "/helios.db")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	keys := make(map[string][]byte)
	for _, nodeID := range enabled {
		key := make([]byte, 32)
		for i := range key {
			key[i] = byte(i) + byte(len(nodeID))
		}
		if err := store.RegisterNode(context.Background(), nodeID, key); err != nil {
			t.Fatalf("register %s: %v", nodeID, err)
		}
		keys[nodeID] = key
	}
	// A node that exists but is not allowed to export.
	guestKey := make([]byte, 32)
	for i := range guestKey {
		guestKey[i] = 0x5a
	}
	if err := store.RegisterNode(context.Background(), "node-guest", guestKey); err != nil {
		t.Fatal(err)
	}
	keys["node-guest"] = guestKey

	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &auth.Verifier{Keys: store, Window: auth.ReplayWindow}
	srv, err := New(Config{Store: store, Verifier: verifier, Admin: hash, SecurityNodes: enabled})
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		httpSrv.Close()
		store.Close()
	})
	return &testEnv{api: srv, http: httpSrv, store: store, key: keys["node-alpha"], client: httpSrv.Client()}, keys
}

func secSection(t *testing.T, observed time.Time, status string, ips ...string) *protocol.PatrolSecurity {
	t.Helper()
	count := len(ips)
	return &protocol.PatrolSecurity{
		ObservedAt:     protocol.ZTime{Time: observed.UTC().Truncate(time.Second)},
		Status:         status,
		Firewall:       "active",
		FirewallSource: "ufw-service",
		Sources: []protocol.SecuritySource{
			{Name: "fail2ban:sshd", Status: status, Count: &count, IPs: append([]string{}, ips...)},
		},
	}
}

func securityBody(t *testing.T, nodeID string, sampleAt time.Time, section *protocol.PatrolSecurity) []byte {
	t.Helper()
	report := protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   fmt.Sprintf("%032x", sampleAt.UnixNano()),
		ObservedAt: sampleAt.UTC().Truncate(time.Second),
		Collector:  "0.3.0",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 9, Available: true},
		},
		Patrol: &protocol.Patrol{Security: section},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *testEnv) signedAs(t *testing.T, key []byte, nodeID string, body []byte, nonce string) *http.Request {
	t.Helper()
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	sig := protocol.Sign(key, ts, nonce, nodeID, body)
	req, err := http.NewRequest(http.MethodPost, e.http.URL+protocol.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(protocol.HeaderNode, nodeID)
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, sig)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func (e *testEnv) deliver(t *testing.T, keys map[string][]byte, nodeID string, body []byte, nonce string) {
	t.Helper()
	resp, _ := e.do(t, e.signedAs(t, keys[nodeID], nodeID, body, nonce))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delivery %s: %d", nodeID, resp.StatusCode)
	}
}

func (e *testEnv) getWith(t *testing.T, session *loginResult, path string) (*http.Response, []byte) {
	t.Helper()
	req := mustRequest(t, http.MethodGet, e.http.URL+path)
	if session != nil {
		req.AddCookie(session.cookie)
	}
	return e.do(t, req)
}

type securityRead struct {
	Now   string `json:"now"`
	Nodes []struct {
		NodeID       string                     `json:"node_id"`
		Security     *protocol.RedactedSecurity `json:"security"`
		UniqueBanned *int                       `json:"unique_banned"`
		Exportable   bool                       `json:"exportable"`
	} `json:"nodes"`
}

func TestSecurityReadsRequireSession(t *testing.T) {
	env, _ := newSecurityEnv(t, "node-alpha")
	for _, path := range []string{"/api/v1/security", "/api/v1/bans.txt"} {
		resp, _ := env.getWith(t, nil, path)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}

func TestSecurityViewRedactsAndFlags(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()

	resp, raw := env.getWith(t, session, "/api/v1/security")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("security: %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var before securityRead
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	if len(before.Nodes) == 0 {
		t.Fatal("known nodes must be listed even without data")
	}
	for _, node := range before.Nodes {
		if node.Security != nil || node.UniqueBanned != nil || node.Exportable {
			t.Fatalf("unexpected data before any report: %+v", node)
		}
	}

	section := secSection(t, now, "complete", "192.0.2.23", "2001:db8::1")
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, section), "nonce-sec-1")

	resp, raw = env.getWith(t, session, "/api/v1/security")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("security: %d", resp.StatusCode)
	}
	if strings.Contains(string(raw), "192.0.2.23") || strings.Contains(string(raw), `"ips"`) {
		t.Fatalf("addresses leaked into the JSON view: %s", raw)
	}
	var after securityRead
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	var alpha, guest *struct {
		NodeID       string                     `json:"node_id"`
		Security     *protocol.RedactedSecurity `json:"security"`
		UniqueBanned *int                       `json:"unique_banned"`
		Exportable   bool                       `json:"exportable"`
	}
	for i := range after.Nodes {
		switch after.Nodes[i].NodeID {
		case "node-alpha":
			alpha = &after.Nodes[i]
		case "node-guest":
			guest = &after.Nodes[i]
		}
	}
	if alpha == nil || alpha.Security == nil {
		t.Fatalf("node-alpha snapshot missing: %s", raw)
	}
	if alpha.UniqueBanned == nil || *alpha.UniqueBanned != 2 {
		t.Fatalf("unique_banned: %v", alpha.UniqueBanned)
	}
	if !alpha.Exportable {
		t.Fatal("a complete, fresh, enabled node must be exportable")
	}
	if guest == nil || guest.Exportable || guest.Security != nil {
		t.Fatalf("guest must stay non-exportable: %+v", guest)
	}
}

// A partial snapshot cannot state how many addresses exist.
func TestSecurityViewUniqueBannedNullWhenPartial(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()
	partial := secSection(t, now, "partial", "192.0.2.23")
	*partial.Sources[0].Count = 7 // more bans than the truncated list shows
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, partial), "nonce-sec-2")

	_, raw := env.getWith(t, session, "/api/v1/security")
	var view securityRead
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	for _, node := range view.Nodes {
		if node.NodeID != "node-alpha" {
			continue
		}
		if node.UniqueBanned != nil {
			t.Fatalf("partial snapshot must not report a count: %v", *node.UniqueBanned)
		}
		if node.Exportable {
			t.Fatal("partial snapshot must not be exportable")
		}
		return
	}
	t.Fatal("node-alpha missing")
}

func TestBansTextExport(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()
	section := secSection(t, now, "complete", "2001:db8::1", "192.0.2.23", "192.0.2.9")
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, section), "nonce-ban-1")

	resp, raw := env.getWith(t, session, "/api/v1/bans.txt?node=node-alpha")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("export: %d %s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := resp.Header.Get("X-Helios-Covered-Nodes"); got != "1" {
		t.Fatalf("covered hosts = %q", got)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"192.0.2.9", "192.0.2.23", "2001:db8::1"}
	if len(lines) != len(want) {
		t.Fatalf("lines: %v", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("order: got %v want %v", lines, want)
		}
	}
}

func TestBansExportRefusals(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()

	cases := []struct {
		name    string
		path    string
		want    int
		setup   func()
		nonce   string
		deliver bool
	}{
		{name: "unknown node", path: "/api/v1/bans.txt?node=node-nope", want: http.StatusNotFound},
		{name: "not enabled", path: "/api/v1/bans.txt?node=node-guest", want: http.StatusConflict},
		{name: "empty node param", path: "/api/v1/bans.txt?node=", want: http.StatusBadRequest},
		{name: "repeated node param", path: "/api/v1/bans.txt?node=node-alpha&node=node-guest", want: http.StatusBadRequest},
		{name: "no snapshot", path: "/api/v1/bans.txt?node=node-alpha", want: http.StatusConflict},
	}
	for _, tc := range cases {
		resp, body := env.getWith(t, session, tc.path)
		if resp.StatusCode != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.name, resp.StatusCode, tc.want, body)
		}
		if tc.want != http.StatusOK && len(body) > 0 && strings.HasPrefix(string(body), "192.0.2") {
			t.Errorf("%s: leaked a list", tc.name)
		}
	}
	_ = keys
	_ = now
}

func TestBansExportRefusesStaleHostAndIncompleteCoverage(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()

	// A stale host: last sample two minutes ago, even with fresh-looking data.
	staleAt := now.Add(-2 * time.Minute)
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", staleAt, secSection(t, now, "complete", "192.0.2.9")), "nonce-stale")
	if resp, _ := env.getWith(t, session, "/api/v1/bans.txt?node=node-alpha"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale host export: %d", resp.StatusCode)
	}

	// Fresh host but an old snapshot.
	env2, keys2 := newSecurityEnv(t, "node-alpha")
	session2 := env2.login(t)
	old := now.Add(-20 * time.Minute)
	env2.deliver(t, keys2, "node-alpha", securityBody(t, "node-alpha", now, secSection(t, old, "complete", "192.0.2.9")), "nonce-old")
	if resp, _ := env2.getWith(t, session2, "/api/v1/bans.txt?node=node-alpha"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("expired snapshot export: %d", resp.StatusCode)
	}

	// Fresh host, fresh snapshot, incomplete coverage.
	env3, keys3 := newSecurityEnv(t, "node-alpha")
	session3 := env3.login(t)
	env3.deliver(t, keys3, "node-alpha", securityBody(t, "node-alpha", now, secSection(t, now, "partial", "192.0.2.9")), "nonce-partial")
	if resp, _ := env3.getWith(t, session3, "/api/v1/bans.txt?node=node-alpha"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("partial export: %d", resp.StatusCode)
	}

	// A snapshot dated in the future is not evidence either.
	env4, keys4 := newSecurityEnv(t, "node-alpha")
	session4 := env4.login(t)
	future := now.Add(10 * time.Minute)
	env4.deliver(t, keys4, "node-alpha", securityBody(t, "node-alpha", now, secSection(t, future, "complete", "192.0.2.9")), "nonce-future")
	if resp, _ := env4.getWith(t, session4, "/api/v1/bans.txt?node=node-alpha"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("future snapshot export: %d", resp.StatusCode)
	}
}

// A complete snapshot with no bans is a real answer, not a refusal.
func TestBansExportAllowsCompleteEmptyList(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()
	empty := secSection(t, now, "complete")
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, empty), "nonce-empty")

	resp, raw := env.getWith(t, session, "/api/v1/bans.txt?node=node-alpha")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("empty export: %d %s", resp.StatusCode, raw)
	}
	if len(raw) != 0 {
		t.Fatalf("body: %q", raw)
	}
	if got := resp.Header.Get("X-Helios-Ban-Count"); got != "0" {
		t.Fatalf("ban count = %q", got)
	}
}

func TestBansGlobalExport(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha", "node-bravo")
	session := env.login(t)
	now := time.Now().UTC()

	// One enabled node has no data: the merged file must fail, not shrink.
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, secSection(t, now, "complete", "192.0.2.9")), "nonce-g1")
	if resp, _ := env.getWith(t, session, "/api/v1/bans.txt"); resp.StatusCode != http.StatusConflict {
		t.Fatalf("partial fleet export: %d", resp.StatusCode)
	}

	env.deliver(t, keys, "node-bravo", securityBody(t, "node-bravo", now, secSection(t, now, "complete", "192.0.2.9", "198.51.100.4")), "nonce-g2")
	resp, raw := env.getWith(t, session, "/api/v1/bans.txt")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("merged export: %d %s", resp.StatusCode, raw)
	}
	if got := resp.Header.Get("X-Helios-Covered-Nodes"); got != "2" {
		t.Fatalf("covered hosts = %q", got)
	}
	if got := strings.TrimSpace(string(raw)); got != "192.0.2.9\n198.51.100.4" {
		t.Fatalf("merged body: %q", got)
	}
}

// Without an allowlist the server must never answer with an empty file.
func TestBansExportDisabledWhenUnconfigured(t *testing.T) {
	env := newTestEnv(t)
	session := env.login(t)
	resp, raw := env.getWith(t, session, "/api/v1/bans.txt")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unconfigured export: %d %s", resp.StatusCode, raw)
	}
	resp, raw = env.getWith(t, session, "/api/v1/bans.txt?node=node-alpha")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unconfigured node export: %d %s", resp.StatusCode, raw)
	}
}

func TestSecurityUnreadableSnapshotIs503(t *testing.T) {
	env, keys := newSecurityEnv(t, "node-alpha")
	session := env.login(t)
	now := time.Now().UTC()
	env.deliver(t, keys, "node-alpha", securityBody(t, "node-alpha", now, secSection(t, now, "complete", "192.0.2.9")), "nonce-corrupt")
	if _, err := env.store.DB().Exec(`UPDATE security_latest SET payload = '{not json'`); err != nil {
		t.Fatal(err)
	}
	resp, raw := env.getWith(t, session, "/api/v1/bans.txt?node=node-alpha")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("corrupt payload: %d %s", resp.StatusCode, raw)
	}
	// The read must not answer with an empty document.
	if body, _ := io.ReadAll(bytes.NewReader(raw)); strings.Contains(string(body), "192.0.2") {
		t.Fatal("corrupt snapshot leaked a list")
	}
}
