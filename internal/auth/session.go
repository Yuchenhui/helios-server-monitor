package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// Session lifetimes for the single administrator.
const (
	SessionIdle     = 30 * time.Minute
	SessionAbsolute = 12 * time.Hour
)

var (
	// ErrNoSession means the cookie does not name the active session.
	ErrNoSession = errors.New("auth: no active session")
	// ErrSessionExpired means the session outlived its idle or absolute limit.
	ErrSessionExpired = errors.New("auth: session expired")
)

// Session is one authenticated browser. There is exactly one at a time, so a
// second login intentionally replaces the first.
type Session struct {
	ID       string
	CSRF     string
	Created  time.Time
	LastSeen time.Time
}

// SessionManager owns the single session. It keeps state in memory: a restart
// logs the operator out, which is acceptable for a tunnel-only console.
type SessionManager struct {
	mu       sync.Mutex
	current  *Session
	idle     time.Duration
	absolute time.Duration
	now      func() time.Time
}

// NewSessionManager builds a manager with the given limits.
func NewSessionManager(idle, absolute time.Duration) *SessionManager {
	if idle <= 0 {
		idle = SessionIdle
	}
	if absolute <= 0 {
		absolute = SessionAbsolute
	}
	return &SessionManager{idle: idle, absolute: absolute, now: time.Now}
}

// Start creates a session, replacing any previous one.
func (m *SessionManager) Start() (*Session, error) {
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.current = &Session{ID: id, CSRF: csrf, Created: now, LastSeen: now}
	clone := *m.current
	return &clone, nil
}

// Validate checks a session cookie without extending its idle timer.
func (m *SessionManager) Validate(id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return nil, ErrNoSession
	}
	if subtle.ConstantTimeCompare([]byte(m.current.ID), []byte(id)) != 1 {
		return nil, ErrNoSession
	}
	if m.expired(m.current, m.now()) {
		m.current = nil
		return nil, ErrSessionExpired
	}
	clone := *m.current
	return &clone, nil
}

// Touch records activity for a validated session.
func (m *SessionManager) Touch(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil || subtle.ConstantTimeCompare([]byte(m.current.ID), []byte(id)) != 1 {
		return ErrNoSession
	}
	now := m.now()
	if m.expired(m.current, now) {
		m.current = nil
		return ErrSessionExpired
	}
	m.current.LastSeen = now
	return nil
}

// End logs the administrator out.
func (m *SessionManager) End() {
	m.mu.Lock()
	m.current = nil
	m.mu.Unlock()
}

// CheckCSRF compares the submitted token with the session's token.
func CheckCSRF(s *Session, token string) bool {
	if s == nil || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.CSRF), []byte(token)) == 1
}

func (m *SessionManager) expired(s *Session, now time.Time) bool {
	if now.Sub(s.Created) > m.absolute {
		return true
	}
	return now.Sub(s.LastSeen) > m.idle
}

func randomToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
