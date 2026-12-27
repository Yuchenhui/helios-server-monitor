// Package api exposes the report ingestion route and the private, loopback-only
// console API. Ingestion is unauthenticated by transport but authenticated by
// per-node signature; everything else requires the single administrator session.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// Config wires the server's dependencies.
type Config struct {
	Store           *storage.Store
	Verifier        *auth.Verifier
	Admin           string // encoded administrator password hash
	EdgeTokenSHA256 string // optional digest of a secret set only by a trusted mTLS proxy
	Sessions        *auth.SessionManager
	Assets          http.Handler // optional static UI
	Inventory       map[string]Asset
	LogoDir         string
	Now             func() time.Time
	// SecurityNodes lists the nodes explicitly allowed to export ban lists.
	// An empty list disables the export entirely: an unconfigured server must
	// never answer with an empty file that reads as "nothing banned".
	SecurityNodes []string

	// securityEnabled is the same list as a set, built once in New.
	securityEnabled map[string]bool
}

// Server holds the HTTP surface. It has no command, restart or shell route.
type Server struct {
	cfg   Config
	mux   *http.ServeMux
	hub   *hub
	login *loginLimiter
	logos map[string][]byte
}

// New validates dependencies and builds the router.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("api: storage is required")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("api: verifier is required")
	}
	if cfg.Admin == "" {
		return nil, errors.New("api: administrator password hash is required")
	}
	if cfg.EdgeTokenSHA256 != "" {
		digest, err := hex.DecodeString(cfg.EdgeTokenSHA256)
		if err != nil || len(digest) != sha256.Size {
			return nil, errors.New("api: invalid edge token digest")
		}
		cfg.EdgeTokenSHA256 = strings.ToLower(cfg.EdgeTokenSHA256)
	}
	if cfg.Sessions == nil {
		cfg.Sessions = auth.NewSessionManager(auth.SessionIdle, auth.SessionAbsolute)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	enabled := make(map[string]bool, len(cfg.SecurityNodes))
	for _, nodeID := range cfg.SecurityNodes {
		enabled[nodeID] = true
	}
	cfg.securityEnabled = enabled
	s := &Server{cfg: cfg, mux: http.NewServeMux(), hub: newHub(), login: newLoginLimiter(5, time.Minute)}
	if err := s.loadInventory(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("POST /api/v1/reports", s.handleReport)
	s.mux.HandleFunc("POST /api/v1/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/logout", s.requireSession(s.handleLogout))
	s.mux.HandleFunc("GET /api/v1/session", s.requireSession(s.handleSession))
	s.mux.HandleFunc("GET /api/v1/nodes", s.requireSession(s.handleNodes))
	s.mux.HandleFunc("GET /api/v1/overview", s.requireSession(s.handleOverview))
	s.mux.HandleFunc("GET /api/v1/provider-logos/{slug}", s.requireSession(s.handleProviderLogo))
	s.mux.HandleFunc("GET /api/v1/inspections", s.requireSession(s.handleInspections))
	s.mux.HandleFunc("GET /api/v1/inspections/{id}", s.requireSession(s.handleInspection))
	s.mux.HandleFunc("GET /api/v1/metrics", s.requireSession(s.handleMetrics))
	s.mux.HandleFunc("GET /api/v1/series", s.requireSession(s.handleSeries))
	s.mux.HandleFunc("GET /api/v1/latest", s.requireSession(s.handleLatest))
	s.mux.HandleFunc("GET /api/v1/patrol", s.requireSession(s.handlePatrol))
	s.mux.HandleFunc("GET /api/v1/security", s.requireSession(s.handleSecurity))
	s.mux.HandleFunc("GET /api/v1/bans.txt", s.requireSession(s.handleBans))
	s.mux.HandleFunc("GET /api/v1/events", s.requireSession(s.handleEvents))
	if s.cfg.Assets != nil {
		s.mux.Handle("/", s.cfg.Assets)
	}
}

// Handler returns the router.
func (s *Server) Handler() http.Handler { return s.mux }

// PublishReport tells connected browsers that a node reported.
func (s *Server) PublishReport(nodeID string, at time.Time) {
	s.hub.publish(event{Type: "report", NodeID: nodeID, At: at.UTC()})
}

// RunMaintenance rolls aggregates and prunes on an interval, logging loudly on
// failure: a silent prune failure is a storage leak.
func (s *Server) RunMaintenance(ctx context.Context, interval time.Duration, logf func(format string, args ...any)) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.cfg.Store.Maintain(ctx); err != nil {
				logf("maintenance failed: %v", err)
			}
		}
	}
}

func (s *Server) requireSession(next func(http.ResponseWriter, *http.Request, *auth.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// A certificate is authenticated per request, not exchanged for a
		// reusable cookie. A bad proxy assertion must never fall back to cookies.
		if values := r.Header.Values("X-Helios-Edge"); len(values) != 0 {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			sum := sha256.Sum256([]byte(values[0]))
			if r.Method != http.MethodGet || err != nil || !net.ParseIP(host).IsLoopback() ||
				len(values) != 1 || len(values[0]) != 64 || s.cfg.EdgeTokenSHA256 == "" ||
				subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(s.cfg.EdgeTokenSHA256)) != 1 {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			next(w, r, nil)
			return
		}
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		session, err := s.cfg.Sessions.Validate(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err := s.cfg.Sessions.Touch(session.ID); err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, session)
	}
}

// ValidateListen refuses any listener that is not on the loopback interface.
func ValidateListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return errors.New("api: listen address must be a loopback IP")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
