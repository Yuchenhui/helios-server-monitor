package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/collector"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

func jsonEscape(path string) string {
	raw, _ := json.Marshal(path)
	return string(raw[1 : len(raw)-1])
}

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeKey(t *testing.T, dir string, key []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "node.key")
	hexKey := ""
	for _, b := range key {
		hexKey += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&0xf])
	}
	if err := os.WriteFile(path, []byte(hexKey+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func syntheticKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestLoadConfigValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeKey(t, dir, syntheticKey(), 0o600)
	cfgJSON := func(extra string) string {
		payload := map[string]any{
			"node_id":  "node-alpha",
			"endpoint": "https://monitor.example.test",
			"key_file": keyPath,
		}
		if extra != "" {
			var more map[string]any
			if err := json.Unmarshal([]byte(extra), &more); err != nil {
				t.Fatal(err)
			}
			for k, v := range more {
				payload[k] = v
			}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	valid := cfgJSON(`{"interval_seconds":15,"mounts":["/"],"queue_max_bytes":131072}`)
	cfg, key, err := Load(writeConfig(t, dir, valid))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.reportURL != "https://monitor.example.test/api/v1/reports" {
		t.Errorf("report url %q", cfg.reportURL)
	}
	if cfg.intervalDur != 15*time.Second {
		t.Errorf("interval %v", cfg.intervalDur)
	}
	if len(key) != 32 {
		t.Errorf("key length %d", len(key))
	}

	bad := map[string]string{
		"http endpoint":  `{"node_id":"node-alpha","endpoint":"http://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `"}`,
		"unknown field":  `{"node_id":"node-alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `","remote":true}`,
		"bad node id":    `{"node_id":"Node Alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `"}`,
		"fast interval":  `{"node_id":"node-alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `","interval_seconds":1}`,
		"remote service": `{"node_id":"node-alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `","services":[{"alias":"api","url":"http://203.0.113.5:80/"}]}`,
		"endpoint path":  `{"node_id":"node-alpha","endpoint":"https://monitor.example.test/api/v1/reports","key_file":"` + jsonEscape(keyPath) + `"}`,
	}
	for name, body := range bad {
		if _, _, err := Load(writeConfig(t, dir, body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLoadConfigRejectsReadableKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix permissions are not enforced on windows")
	}
	dir := t.TempDir()
	keyPath := writeKey(t, dir, syntheticKey(), 0o644)
	body := `{"node_id":"node-alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `"}`
	if _, _, err := Load(writeConfig(t, dir, body)); err == nil {
		t.Fatal("group readable key accepted")
	}
}

func TestLoadConfigRejectsShortKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeKey(t, dir, make([]byte, 16), 0o600)
	body := `{"node_id":"node-alpha","endpoint":"https://monitor.example.test","key_file":"` + jsonEscape(keyPath) + `"}`
	if _, _, err := Load(writeConfig(t, dir, body)); err == nil {
		t.Fatal("16 byte key accepted")
	}
}

func TestQueueBoundsAndExpiry(t *testing.T) {
	q := NewQueue(100, 10*time.Minute)
	item := func(id string, size int) Item {
		return Item{SampleID: id, Body: make([]byte, size), QueuedAt: time.Now()}
	}
	q.Push(item("a", 40))
	q.Push(item("b", 40))
	if dropped := q.Push(item("c", 40)); dropped != 1 {
		t.Fatalf("expected one eviction, got %d", dropped)
	}
	if q.Len() != 2 || q.Bytes() != 80 {
		t.Fatalf("queue state: len=%d bytes=%d", q.Len(), q.Bytes())
	}
	if front, _ := q.Front(); front.SampleID != "b" {
		t.Fatalf("oldest item is %s", front.SampleID)
	}
	if dropped := q.Push(item("huge", 101)); dropped != 1 {
		t.Fatal("oversized item was not dropped")
	}
	if q.Evicted() != 2 {
		t.Fatalf("evictions %d", q.Evicted())
	}

	old := NewQueue(1000, time.Minute)
	old.Push(Item{SampleID: "old", Body: []byte("x"), QueuedAt: time.Now().Add(-2 * time.Minute)})
	old.Push(Item{SampleID: "new", Body: []byte("x"), QueuedAt: time.Now()})
	if pruned := old.Prune(time.Now()); pruned != 1 {
		t.Fatalf("pruned %d", pruned)
	}
	if front, _ := old.Front(); front.SampleID != "new" {
		t.Fatalf("front is %s", front.SampleID)
	}
}

func TestSenderOutcomesAndFreshSignatures(t *testing.T) {
	key := syntheticKey()
	const nodeID = "node-alpha"
	var mu sync.Mutex
	var signatures []string
	statuses := []int{http.StatusNoContent, http.StatusConflict, http.StatusInternalServerError, http.StatusUnauthorized}
	var attempts int

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != protocol.Path {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if _, err := protocol.Parse(body); err != nil {
			t.Errorf("agent produced an invalid report: %v", err)
		}
		ts := r.Header.Get(protocol.HeaderTimestamp)
		nonce := r.Header.Get(protocol.HeaderNonce)
		sig := r.Header.Get(protocol.HeaderSignature)
		if err := protocol.Verify(key, sig, ts, nonce, r.Header.Get(protocol.HeaderNode), body); err != nil {
			t.Errorf("signature rejected: %v", err)
		}
		mu.Lock()
		signatures = append(signatures, sig)
		status := statuses[attempts]
		attempts++
		mu.Unlock()
		w.WriteHeader(status)
	}))
	defer server.Close()

	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sender := NewSenderWithClient(client, server.URL+protocol.Path, nodeID, key)
	sender.now = func() time.Time { return time.Unix(1768464000, 0).UTC() }

	want := []Outcome{OutcomeAccepted, OutcomeDuplicate, OutcomeRetry, OutcomeRejected}
	for i, expected := range want {
		outcome, status, _ := sender.Send(context.Background(), sampleBody(t, nodeID))
		if outcome != expected {
			t.Fatalf("attempt %d: got %v (%d) want %v", i, outcome, status, expected)
		}
	}
	if len(signatures) != 4 {
		t.Fatalf("attempts %d", len(signatures))
	}
	if signatures[0] == signatures[1] {
		t.Error("retries reused a signature")
	}
}

func sampleBody(t *testing.T, nodeID string) []byte {
	t.Helper()
	sampleID, err := NewSampleID()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   sampleID,
		ObservedAt: time.Unix(1768464000, 0).UTC(),
		Collector:  "test",
		Metrics:    []protocol.Metric{{Name: "uptime.s", Unit: "seconds", Value: 1, Available: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestSenderDoesNotFollowRedirects(t *testing.T) {
	key := syntheticKey()
	var followed bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	sender := NewSenderWithClient(client, server.URL+protocol.Path, "node-alpha", key)
	outcome, status, err := sender.Send(context.Background(), sampleBody(t, "node-alpha"))
	if outcome != OutcomeRejected || status != http.StatusTemporaryRedirect || err == nil {
		t.Fatalf("redirect: outcome=%v status=%d err=%v", outcome, status, err)
	}
	if followed {
		t.Fatal("agent followed a redirect")
	}
}

func TestBuildItemProducesValidReport(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"stat":      "cpu  1 0 1 10 0 0 0 0 0 0\n",
		"meminfo":   "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
		"uptime":    "42.5 10.0\n",
		"net/dev":   " face |bytes\n  eth0: 10 0 0 0 0 0 0 0 20 0 0 0 0 0 0 0\n",
		"diskstats": "8 0 sda 1 0 2 0 3 0 4 0 0 0 0\n",
	}
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{NodeID: "node-alpha", ProcRoot: root, Mounts: []string{root}}
	sampler := collector.New(cfg.ProcRoot)
	sampler.Mounts = cfg.Mounts
	item, err := buildItem(cfg, sampler, nil, nil)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	report, err := protocol.Parse(item.Body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if report.NodeID != "node-alpha" || report.SampleID != item.SampleID || len(report.SampleID) != 32 {
		t.Fatalf("report identity: %+v", report)
	}
	if report.ObservedAt.Location() != time.UTC {
		t.Fatalf("observed at %v", report.ObservedAt)
	}
	var uptime *protocol.Metric
	for i := range report.Metrics {
		if report.Metrics[i].Name == "uptime.s" {
			uptime = &report.Metrics[i]
		}
	}
	if uptime == nil || !uptime.Available || uptime.Value != 42.5 {
		t.Fatalf("uptime metric: %+v", uptime)
	}
	var encoded map[string]any
	if err := json.Unmarshal(item.Body, &encoded); err != nil {
		t.Fatal(err)
	}
}
