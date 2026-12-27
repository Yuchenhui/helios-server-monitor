package api

import (
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
)

const (
	sessionCookie = "helios_session"
	csrfHeader    = "X-Helios-CSRF"
)

// loginLimiter throttles password attempts per source address.
type loginLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string][]time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, entries: make(map[string][]time.Time)}
}

func (l *loginLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 1024 {
		for key, times := range l.entries {
			if len(times) == 0 || now.Sub(times[len(times)-1]) > l.window {
				delete(l.entries, key)
			}
		}
	}
	times := l.entries[ip][:0:0]
	for _, t := range l.entries[ip] {
		if now.Sub(t) <= l.window {
			times = append(times, t)
		}
	}
	if len(times) >= l.max {
		l.entries[ip] = times
		return false
	}
	l.entries[ip] = append(times, now)
	return true
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	now := s.cfg.Now()
	if !s.login.allow(ip, now) {
		writeError(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if err := auth.VerifyPassword(s.cfg.Admin, body.Password); err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	session, err := s.cfg.Sessions.Start()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session failed")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    session.ID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.SessionAbsolute / time.Second),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf":       session.CSRF,
		"expires_at": session.Created.Add(auth.SessionAbsolute).UTC(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, session *auth.Session) {
	if !auth.CheckCSRF(session, r.Header.Get(csrfHeader)) {
		writeError(w, http.StatusForbidden, "csrf")
		return
	}
	s.cfg.Sessions.End()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSession(w http.ResponseWriter, _ *http.Request, session *auth.Session) {
	if session == nil {
		writeJSON(w, http.StatusOK, map[string]bool{"certificate": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"csrf":       session.CSRF,
		"expires_at": session.Created.Add(auth.SessionAbsolute).UTC(),
	})
}
