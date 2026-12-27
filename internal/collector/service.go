package collector

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// Service is one fixed loopback health check. Targets come from the local
// agent config; nothing can change them remotely.
type Service struct {
	Alias string `json:"alias"`
	URL   string `json:"url"`
}

var aliasPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Validate enforces a loopback-only HTTP target so a misplaced config cannot
// turn the agent into a request forwarder.
func (s Service) Validate() error {
	if !aliasPattern.MatchString(s.Alias) {
		return fmt.Errorf("service alias %q must match %s", s.Alias, aliasPattern)
	}
	u, err := url.Parse(s.URL)
	if err != nil {
		return fmt.Errorf("service %s: invalid url: %v", s.Alias, err)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("service %s: scheme must be http", s.Alias)
	}
	if u.User != nil {
		return fmt.Errorf("service %s: credentials in url are not allowed", s.Alias)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("service %s: host must be a loopback IP literal", s.Alias)
	}
	if u.Port() == "" {
		return fmt.Errorf("service %s: explicit port required", s.Alias)
	}
	return nil
}

// ProbeServices checks every service concurrently and returns one state and
// one latency metric per service. A slow probe cannot delay host sampling
// because callers run this alongside Sample.
func ProbeServices(ctx context.Context, services []Service, timeout time.Duration) []protocol.Metric {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	out := make([]protocol.Metric, len(services)*2)
	var wg sync.WaitGroup
	for i, svc := range services {
		wg.Add(1)
		go func(i int, svc Service) {
			defer wg.Done()
			state, latency, ok := probe(ctx, client, svc)
			dims := map[string]string{"service": svc.Alias}
			out[2*i] = metric("service.state", "state", dims, state, ok)
			if ok && state == 1 {
				out[2*i+1] = metric("service.latency", "milliseconds", dims, latency, true)
			} else {
				out[2*i+1] = metric("service.latency", "milliseconds", dims, 0, false)
			}
		}(i, svc)
	}
	wg.Wait()
	return out
}

func probe(ctx context.Context, client *http.Client, svc Service) (state float64, latencyMs float64, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.URL, nil)
	if err != nil {
		return 0, 0, false
	}
	req.Header.Set("User-Agent", "helios-agent")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, true // the probe ran and failed: state is a real observation
	}
	defer resp.Body.Close()
	// Drain a bounded amount so the transport can reuse the connection, and
	// never retain the body.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	elapsed := float64(time.Since(start).Microseconds()) / 1000
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return 1, elapsed, true
	}
	return 0, 0, true
}
