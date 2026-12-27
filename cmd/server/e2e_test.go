package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/api"
	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
	"github.com/Yuchenhui/helios-server-monitor/web"
)

const e2ePassword = "synthetic test password"

type env struct {
	base   string
	client *http.Client
	key    []byte
	store  *storage.Store
}

// startEnv builds the same stack main() builds, on an ephemeral loopback port.
func startEnv(t *testing.T) *env {
	t.Helper()
	store, err := storage.Open(t.TempDir() + "/helios.db")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	key := bytes.Repeat([]byte{0x2a}, 32)
	if err := store.RegisterNode(context.Background(), "node-alpha", key); err != nil {
		t.Fatalf("register: %v", err)
	}
	hash, err := auth.HashPassword(e2ePassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	srv, err := api.New(api.Config{
		Store:    store,
		Verifier: &auth.Verifier{Keys: store, Window: auth.ReplayWindow},
		Admin:    hash,
		Sessions: auth.NewSessionManager(auth.SessionIdle, auth.SessionAbsolute),
		Assets:   web.Handler(),
	})
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	httpServer := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go httpServer.Serve(listener)
	t.Cleanup(func() {
		httpServer.Close()
		store.Close()
	})
	jar, _ := cookiejar.New(nil)
	return &env{
		base:   "http://" + listener.Addr().String(),
		client: &http.Client{Jar: jar, Timeout: 5 * time.Second},
		key:    key,
		store:  store,
	}
}

func (e *env) postReport(t *testing.T, nonce string, observed time.Time) int {
	t.Helper()
	body, _ := json.Marshal(protocol.Report{
		Schema:     protocol.SchemaVersion,
		NodeID:     "node-alpha",
		SampleID:   fmt.Sprintf("%032x", observed.UnixNano()),
		ObservedAt: observed.UTC(),
		Collector:  "e2e",
		Metrics: []protocol.Metric{
			{Name: "cpu.pct", Unit: "pct", Dims: map[string]string{"mode": "total"}, Value: 21.5, Available: true},
			{Name: "mem.used", Unit: "bytes", Dims: map[string]string{"measure": "used"}, Value: 512 * 1024 * 1024, Available: true},
			{Name: "uptime.s", Unit: "seconds", Value: 7200, Available: true},
			{Name: "service.state", Unit: "state", Dims: map[string]string{"service": "api"}, Value: 1, Available: true},
			{Name: "service.latency", Unit: "milliseconds", Dims: map[string]string{"service": "api"}, Value: 4, Available: true},
		},
	})
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())
	sig := protocol.Sign(e.key, ts, nonce, "node-alpha", body)
	req, _ := http.NewRequest(http.MethodPost, e.base+protocol.Path, bytes.NewReader(body))
	req.Header.Set(protocol.HeaderNode, "node-alpha")
	req.Header.Set(protocol.HeaderTimestamp, ts)
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, sig)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("post report: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (e *env) get(t *testing.T, path string, out any) int {
	t.Helper()
	resp, err := e.client.Get(e.base + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}
	return resp.StatusCode
}

func (e *env) login(t *testing.T) {
	t.Helper()
	payload := strings.NewReader(fmt.Sprintf(`{"password":%q}`, e2ePassword))
	resp, err := e.client.Post(e.base+"/api/v1/login", "application/json", payload)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status: %d", resp.StatusCode)
	}
	io.Copy(io.Discard, resp.Body)
}

func TestEndToEndReportToDashboard(t *testing.T) {
	e := startEnv(t)

	// The dashboard shell is served without a session; data is not.
	resp, err := e.client.Get(e.base + "/")
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(page, []byte("Helios")) {
		t.Fatalf("index: status=%d body=%d bytes", resp.StatusCode, len(page))
	}
	if !bytes.Contains(page, []byte("assets/")) {
		t.Fatal("dashboard bundle not referenced")
	}
	if code := e.get(t, "/api/v1/nodes", nil); code != http.StatusUnauthorized {
		t.Fatalf("nodes without session: %d", code)
	}

	if code := e.postReport(t, "e2e-nonce-1", time.Now()); code != http.StatusNoContent {
		t.Fatalf("first report: %d", code)
	}
	if code := e.postReport(t, "e2e-nonce-1", time.Now()); code != http.StatusConflict {
		t.Fatalf("replay: %d", code)
	}

	e.login(t)

	var listing struct {
		StaleAfterSecs int `json:"stale_after_secs"`
		Nodes          []struct {
			NodeID       string `json:"node_id"`
			LastReceived string `json:"last_received"`
			Samples      int64  `json:"samples"`
			Stale        bool   `json:"stale"`
		} `json:"nodes"`
	}
	if code := e.get(t, "/api/v1/nodes", &listing); code != http.StatusOK {
		t.Fatalf("nodes: %d", code)
	}
	if len(listing.Nodes) != 1 || listing.Nodes[0].Samples != 1 || listing.Nodes[0].Stale {
		t.Fatalf("nodes payload: %+v", listing)
	}
	if listing.StaleAfterSecs != 45 {
		t.Fatalf("stale threshold: %d", listing.StaleAfterSecs)
	}

	var latest struct {
		ObservedAt string `json:"observed_at"`
		Metrics    []struct {
			Name  string            `json:"name"`
			Value float64           `json:"value"`
			Dims  map[string]string `json:"dims"`
		} `json:"metrics"`
	}
	if code := e.get(t, "/api/v1/latest?node=node-alpha", &latest); code != http.StatusOK {
		t.Fatalf("latest: %d", code)
	}
	if len(latest.Metrics) < 5 {
		t.Fatalf("latest metrics: %d", len(latest.Metrics))
	}

	var series struct {
		Source string `json:"source"`
		Points []struct {
			Avg     float64 `json:"avg"`
			Missing bool    `json:"missing"`
		} `json:"points"`
	}
	if code := e.get(t, "/api/v1/series?node=node-alpha&metric=cpu.pct%7Cmode%3Dtotal", &series); code != http.StatusOK {
		t.Fatalf("series: %d", code)
	}
	if len(series.Points) != 1 || series.Points[0].Avg != 21.5 || series.Points[0].Missing {
		t.Fatalf("series payload: %+v", series)
	}

	// Age the stored sample: the console must call the node stale, not idle.
	if _, err := e.store.DB().Exec(`UPDATE samples SET received_at = ?`, time.Now().Add(-2*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if code := e.get(t, "/api/v1/nodes", &listing); code != http.StatusOK {
		t.Fatalf("nodes after aging: %d", code)
	}
	if !listing.Nodes[0].Stale {
		t.Fatal("aged node not marked stale")
	}
}

func TestSSEReportEventOnRealListener(t *testing.T) {
	e := startEnv(t)
	e.login(t)
	req, _ := http.NewRequest(http.MethodGet, e.base+"/api/v1/events", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status: %d", resp.StatusCode)
	}
	reader := bufio.NewReader(resp.Body)
	if line, _ := reader.ReadString('\n'); line != "event: hello\n" {
		t.Fatalf("hello: %q", line)
	}
	if code := e.postReport(t, "sse-nonce-1", time.Now()); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if line == "event: report\n" {
			return
		}
	}
	t.Fatal("no report event")
}
