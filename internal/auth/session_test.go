package auth

import (
	"errors"
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(hash, "correct horse battery"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
	if err := VerifyPassword(hash, "correct horse batterY"); !errors.Is(err, ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := VerifyPassword("bcrypt$10$x$y", "whatever"); err == nil {
		t.Fatal("foreign scheme accepted")
	}
	if err := VerifyPassword("pbkdf2-sha256$10$AAAA$AAAA", "whatever"); err == nil {
		t.Fatal("weak iteration count accepted")
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	now := time.Unix(1768464000, 0).UTC()
	m := NewSessionManager(10*time.Minute, time.Hour)
	m.now = func() time.Time { return now }

	s, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Validate(s.ID); err != nil {
		t.Fatalf("fresh session rejected: %v", err)
	}
	now = now.Add(5 * time.Minute)
	if err := m.Touch(s.ID); err != nil {
		t.Fatalf("touch: %v", err)
	}
	now = now.Add(9 * time.Minute)
	if _, err := m.Validate(s.ID); err != nil {
		t.Fatalf("session expired too early: %v", err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := m.Validate(s.ID); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("idle expiry: %v", err)
	}
	if _, err := m.Validate(s.ID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expired session was not cleared: %v", err)
	}

	now = time.Unix(1768464000, 0).UTC()
	second, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Minute)
	if err := m.Touch(second.ID); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("absolute expiry: %v", err)
	}
}

func TestSingleSessionReplacesPrevious(t *testing.T) {
	m := NewSessionManager(time.Hour, time.Hour)
	first, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Validate(first.ID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("previous session still valid: %v", err)
	}
	if _, err := m.Validate(second.ID); err != nil {
		t.Fatalf("current session rejected: %v", err)
	}
	m.End()
	if _, err := m.Validate(second.ID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session survived logout: %v", err)
	}
}

func TestCSRFCheck(t *testing.T) {
	m := NewSessionManager(time.Hour, time.Hour)
	s, err := m.Start()
	if err != nil {
		t.Fatal(err)
	}
	if CheckCSRF(s, "") {
		t.Fatal("empty csrf accepted")
	}
	if CheckCSRF(s, s.CSRF+"x") {
		t.Fatal("wrong csrf accepted")
	}
	if !CheckCSRF(s, s.CSRF) {
		t.Fatal("valid csrf rejected")
	}
	if CheckCSRF(nil, s.CSRF) {
		t.Fatal("nil session accepted")
	}
}
