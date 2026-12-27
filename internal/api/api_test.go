package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

type testEnv struct {
	api    *Server
	http   *httptest.Server
	store  *storage.Store
	key    []byte
	client *http.Client
}

const testPassword = "correct horse battery"

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	store, err := storage.Open(t.TempDir() + "/helios.db")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	if err := store.RegisterNode(context.Background(), "node-alpha", key); err != nil {
		t.Fatalf("register: %v", err)
	}
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	verifier := &auth.Verifier{Keys: store, Window: auth.ReplayWindow}
	api, err := New(Config{Store: store, Verifier: verifier, Admin: hash})
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(func() {
		srv.Close()
		store.Close()
	})
	return &testEnv{api: api, http: srv, store: store, key: key, client: srv.Client()}
}

func reportBody(nodeID string) []byte {
	now := time.Now().UTC().Truncate(time.Second)
	body, _ := json.Marshal(protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     nodeID,
		SampleID:   fmt.Sprintf("%032x", now.UnixNano()),
		ObservedAt: now,
		Collector:  "test",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 12, Available: true},
			{Name: "uptime.s", Unit: "seconds", Value: 60, Available: true},
		},
	})
	return body
}

func (e *testEnv) signed(t *testing.T, body []byte, nonce string) *http.Request {
	t.Helper()
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	sig := protocol.Sign(e.key, ts, nonce, "node-alpha", body)
	req, err := http.NewRequest(http.MethodPost, e.http.URL+protocol.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(protocol.HeaderNode, "node-alpha")
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, sig)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func (e *testEnv) do(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, body
}

func TestIngestLifecycle(t *testing.T) {
	e := newTestEnv(t)
	body := reportBody("node-alpha")

	resp, _ := e.do(t, e.signed(t, body, "nonce-aaa1"))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("first delivery: %d", resp.StatusCode)
	}
	// A retry carries a fresh nonce but the same sample ID: 204, no duplicate.
	resp, _ = e.do(t, e.signed(t, body, "nonce-aaa2"))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("retry: %d", resp.StatusCode)
	}
	// Replaying the exact signed request must be refused.
	resp, _ = e.do(t, e.signed(t, body, "nonce-aaa1"))
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replay: %d", resp.StatusCode)
	}
	// Tampered body under a signature made for the original bytes.
	tampered := bytes.Replace(body, []byte(`"value":12`), []byte(`"value":99`), 1)
	req := e.signed(t, body, "nonce-aaa3")
	req.Body = io.NopCloser(bytes.NewReader(tampered))
	req.ContentLength = int64(len(tampered))
	resp, _ = e.do(t, req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered: %d", resp.StatusCode)
	}
	nodes, err := e.store.Nodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Samples != 1 {
		t.Fatalf("stored samples: %+v", nodes)
	}
}

func TestIngestRejectsUnknownNodeAndOversizedBody(t *testing.T) {
	e := newTestEnv(t)
	req := e.signed(t, reportBody("node-alpha"), "nonce-bbb1")
	req.Header.Set(protocol.HeaderNode, "node-beta")
	resp, _ := e.do(t, req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown node: %d", resp.StatusCode)
	}
	huge := bytes.Repeat([]byte("a"), protocol.MaxBodyBytes+10)
	req = e.signed(t, huge, "nonce-bbb2")
	resp, _ = e.do(t, req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: %d", resp.StatusCode)
	}
}

func TestPrivateReadsRequireSession(t *testing.T) {
	e := newTestEnv(t)
	for _, path := range []string{"/api/v1/nodes", "/api/v1/metrics?node=node-alpha", "/api/v1/events"} {
		resp, _ := e.do(t, mustRequest(t, http.MethodGet, e.http.URL+path))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header present", path)
		}
	}
	if resp, _ := e.do(t, mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/series?node=node-alpha&metric=uptime.s")); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("series: %d", resp.StatusCode)
	}
}

func TestLoginSessionAndCSRF(t *testing.T) {
	e := newTestEnv(t)
	bad := bytes.NewReader([]byte(`{"password":"wrong password here"}`))
	resp, _ := e.do(t, mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/login", bad))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad password: %d", resp.StatusCode)
	}

	login := e.login(t)
	if login == nil {
		t.Fatal("login failed")
	}
	cookie, csrf := login.cookie, login.csrf

	nodesReq := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/nodes")
	nodesReq.AddCookie(cookie)
	resp, body := e.do(t, nodesReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("nodes: %d", resp.StatusCode)
	}
	var listing struct {
		Nodes []nodeView `json:"nodes"`
	}
	if err := json.Unmarshal(body, &listing); err != nil || len(listing.Nodes) != 1 {
		t.Fatalf("nodes payload: %s %v", body, err)
	}

	logout := mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/logout")
	logout.AddCookie(cookie)
	resp, _ = e.do(t, logout)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without csrf: %d", resp.StatusCode)
	}
	logout = mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/logout")
	logout.AddCookie(cookie)
	logout.Header.Set(csrfHeader, csrf)
	if resp, _ := e.do(t, logout); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	nodesReq = mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/nodes")
	nodesReq.AddCookie(cookie)
	if resp, _ := e.do(t, nodesReq); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session survived logout: %d", resp.StatusCode)
	}
}

func TestSecondLoginReplacesFirstSession(t *testing.T) {
	e := newTestEnv(t)
	first := e.login(t)
	second := e.login(t)
	if first == nil || second == nil {
		t.Fatal("login failed")
	}
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/nodes")
	req.AddCookie(first.cookie)
	if resp, _ := e.do(t, req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first session still valid: %d", resp.StatusCode)
	}
	req = mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/nodes")
	req.AddCookie(second.cookie)
	if resp, _ := e.do(t, req); resp.StatusCode != http.StatusOK {
		t.Fatalf("second session rejected: %d", resp.StatusCode)
	}
}

func TestSSEDeliversReportEvent(t *testing.T) {
	e := newTestEnv(t)
	session := e.login(t)
	if session == nil {
		t.Fatal("login failed")
	}
	req := mustRequest(t, http.MethodGet, e.http.URL+"/api/v1/events")
	req.AddCookie(session.cookie)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := e.client.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status: %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || line != "event: hello\n" {
		t.Fatalf("hello event: %q %v", line, err)
	}
	if resp, _ := e.do(t, e.signed(t, reportBody("node-alpha"), "nonce-sse1")); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ingest during SSE: %d", resp.StatusCode)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read event: %v", err)
		}
		if line == "event: report\n" {
			payload, _ := reader.ReadString('\n')
			if !bytes.Contains([]byte(payload), []byte("node-alpha")) {
				t.Fatalf("event payload: %q", payload)
			}
			return
		}
	}
	t.Fatal("no report event received")
}

type loginResult struct {
	cookie *http.Cookie
	csrf   string
}

func (e *testEnv) login(t *testing.T) *loginResult {
	t.Helper()
	body := bytes.NewReader([]byte(`{"password":"` + testPassword + `"}`))
	resp, payload := e.do(t, mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/login", body))
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var parsed struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(payload, &parsed); err != nil {
		t.Fatalf("login payload: %v", err)
	}
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			return &loginResult{cookie: c, csrf: parsed.CSRF}
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func mustRequest(t *testing.T, method, url string, body ...io.Reader) *http.Request {
	t.Helper()
	var reader io.Reader
	if len(body) > 0 {
		reader = body[0]
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestLoginRateLimit(t *testing.T) {
	e := newTestEnv(t)
	for i := 0; i < 5; i++ {
		body := bytes.NewReader([]byte(`{"password":"wrong password here"}`))
		resp, _ := e.do(t, mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/login", body))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, resp.StatusCode)
		}
	}
	body := bytes.NewReader([]byte(`{"password":"` + testPassword + `"}`))
	resp, _ := e.do(t, mustRequest(t, http.MethodPost, e.http.URL+"/api/v1/login", body))
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("sixth attempt: %d", resp.StatusCode)
	}
}

func TestLoopbackBindRequired(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8080", "192.0.2.5:8080", ":8080", "[::]:8080"} {
		if err := ValidateListen(addr); err == nil {
			t.Errorf("%s accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		if err := ValidateListen(addr); err != nil {
			t.Errorf("%s rejected: %v", addr, err)
		}
	}
}
