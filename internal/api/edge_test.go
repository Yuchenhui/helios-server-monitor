package api

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCertificateEdge(t *testing.T) {
	e := newTestEnv(t)
	secret := strings.Repeat("a", 64)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))
	cookie, err := e.api.cfg.Sessions.Start()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, peer, method, path string
		values                   []string
		want                     int
	}{
		{"disabled", "127.0.0.1:1", "GET", "/api/v1/session", []string{secret}, 401},
		{"missing", "127.0.0.1:1", "GET", "/api/v1/overview", nil, 401},
		{"wrong", "127.0.0.1:1", "GET", "/api/v1/overview", []string{"forged"}, 401},
		{"duplicate", "127.0.0.1:1", "GET", "/api/v1/session", []string{secret, secret}, 401},
		{"external", "192.0.2.1:80", "GET", "/api/v1/session", []string{secret}, 401},
		{"write", "127.0.0.1:1", "POST", "/api/v1/logout", []string{secret}, 401},
		{"session", "127.0.0.1:1", "GET", "/api/v1/session", []string{secret}, 200},
		{"overview", "[::1]:1", "GET", "/api/v1/overview", []string{secret}, 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			e.api.cfg.EdgeTokenSHA256 = hash
			if c.name == "disabled" {
				e.api.cfg.EdgeTokenSHA256 = ""
			}
			r := httptest.NewRequest(c.method, c.path, nil)
			r.RemoteAddr = c.peer
			for _, value := range c.values {
				r.Header.Add("X-Helios-Edge", value)
			}
			if c.name == "wrong" {
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie.ID})
			}
			w := httptest.NewRecorder()
			e.api.Handler().ServeHTTP(w, r)
			if w.Code != c.want || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("status %d", w.Code)
			}
			if c.name == "session" && !strings.Contains(w.Body.String(), `"certificate":true`) {
				t.Fatal("certificate session missing")
			}
		})
	}
	if _, err := e.api.cfg.Sessions.Validate(cookie.ID); err != nil {
		t.Fatal(err)
	}
}
