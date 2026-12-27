package protocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// CanonicalPrefix versions the signed string. Changing the prefix, the method,
// the path or the field order is a protocol break and requires a new prefix.
const CanonicalPrefix = "helios-report-v1"

// ErrSignature is returned for any signature mismatch. Callers must not
// distinguish "unknown node" from "bad signature" to a remote peer.
var ErrSignature = errors.New("signature mismatch")

// Canonical builds the exact byte string an agent signs and the server
// verifies:
//
//	helios-report-v1\nPOST\n/api/v1/reports\n<timestamp>\n<nonce>\n<node id>\n<body>
//
// The body is appended as received, never re-encoded.
func Canonical(timestamp, nonce, nodeID string, body []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(CanonicalPrefix) + len(timestamp) + len(nonce) + len(nodeID) + len(body) + 16)
	b.WriteString(CanonicalPrefix)
	b.WriteByte('\n')
	b.WriteString(Method)
	b.WriteByte('\n')
	b.WriteString(Path)
	b.WriteByte('\n')
	b.WriteString(timestamp)
	b.WriteByte('\n')
	b.WriteString(nonce)
	b.WriteByte('\n')
	b.WriteString(nodeID)
	b.WriteByte('\n')
	b.Write(body)
	return b.Bytes()
}

// Sign returns the lowercase hex HMAC-SHA256 signature for one request.
func Sign(key []byte, timestamp, nonce, nodeID string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(Canonical(timestamp, nonce, nodeID, body))
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify reports whether signature is a valid HMAC for these inputs.
// Comparison is constant time.
func Verify(key []byte, signature, timestamp, nonce, nodeID string, body []byte) error {
	got, err := hex.DecodeString(signature)
	if err != nil || len(got) != sha256.Size {
		return ErrSignature
	}
	want, err := hex.DecodeString(Sign(key, timestamp, nonce, nodeID, body))
	if err != nil {
		return fmt.Errorf("protocol: internal signature encoding: %w", err)
	}
	if !hmac.Equal(got, want) {
		return ErrSignature
	}
	return nil
}
