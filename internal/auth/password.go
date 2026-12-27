package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Password parameters. PBKDF2-HMAC-SHA256 from the standard library avoids a
// dependency while staying a documented, reviewable construction; the
// iteration count is stored with the hash so it can be raised later without
// invalidating an existing administrator record.
const (
	passwordScheme     = "pbkdf2-sha256"
	passwordIterations = 600_000
	passwordSaltBytes  = 16
	passwordKeyBytes   = 32
)

// ErrPassword means the supplied password does not match the stored hash.
var ErrPassword = errors.New("auth: password mismatch")

// HashPassword returns an encoded hash: scheme$iterations$salt$key, base64
// (raw, no padding) for the binary parts.
func HashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("auth: administrator password must be at least 12 characters")
	}
	salt := make([]byte, passwordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, passwordKeyBytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%d$%s$%s", passwordScheme, passwordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// ValidatePasswordHash checks the stored format without a password, so the
// server can refuse to start on a malformed administrator record.
func ValidatePasswordHash(encoded string) error {
	_, _, _, err := parseHash(encoded)
	return err
}

func parseHash(encoded string) (iterations int, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return 0, nil, nil, errors.New("auth: unsupported password hash")
	}
	iterations, err = strconv.Atoi(parts[1])
	if err != nil || iterations < 100_000 || iterations > 5_000_000 {
		return 0, nil, nil, errors.New("auth: invalid password hash parameters")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return 0, nil, nil, errors.New("auth: invalid password salt")
	}
	key, err = base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 {
		return 0, nil, nil, errors.New("auth: invalid password hash")
	}
	return iterations, salt, key, nil
}

// VerifyPassword compares a candidate against an encoded hash in constant time.
func VerifyPassword(encoded, password string) error {
	iterations, salt, want, err := parseHash(encoded)
	if err != nil {
		return err
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrPassword
	}
	return nil
}
