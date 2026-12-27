package auth

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

type vectorFile struct {
	Clock struct {
		VectorNow string `json:"vector_now"`
	} `json:"clock"`
	Keys  map[string]string `json:"keys"`
	Cases []vectorCase      `json:"cases"`
}

type vectorCase struct {
	ID           string `json:"id"`
	Node         string `json:"node"`
	Timestamp    string `json:"timestamp"`
	Nonce        string `json:"nonce"`
	Key          string `json:"key"`
	Body         string `json:"body"`
	Signature    string `json:"signature"`
	ExpectStatus int    `json:"expect_status"`
	Replay       bool   `json:"replay"`
}

func loadVectors(t *testing.T) (vectorFile, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/test-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	now, err := time.Parse(time.RFC3339, vf.Clock.VectorNow)
	if err != nil {
		t.Fatalf("vector clock: %v", err)
	}
	return vf, now
}

func newTestVerifier(t *testing.T, vf vectorFile, now time.Time) *Verifier {
	t.Helper()
	keys := NewMemoryKeys()
	for name, hexKey := range vf.Keys {
		key, err := hex.DecodeString(hexKey)
		if err != nil {
			t.Fatalf("key %s: %v", name, err)
		}
		node := "node-alpha"
		if name == "beta" {
			node = "node-beta"
		}
		if err := keys.Set(node, key); err != nil {
			t.Fatalf("set key: %v", err)
		}
	}
	v := NewVerifier(keys)
	v.Now = func() time.Time { return now }
	return v
}

func TestVectorsStatuses(t *testing.T) {
	vf, now := loadVectors(t)
	for _, tc := range vf.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			v := newTestVerifier(t, vf, now)
			req := Request{
				NodeID:    tc.Node,
				Timestamp: tc.Timestamp,
				Nonce:     tc.Nonce,
				Signature: tc.Signature,
				Body:      []byte(tc.Body),
			}
			status, report, _ := v.Verify(context.Background(), req)
			if int(status) != tc.ExpectStatus {
				t.Fatalf("first attempt: got %d want %d", status, tc.ExpectStatus)
			}
			if status == StatusAccepted {
				if report == nil || report.SampleID == "" {
					t.Fatal("accepted without a parsed report")
				}
			}
			if tc.Replay {
				status, _, err := v.Verify(context.Background(), req)
				if status != StatusReplayed {
					t.Fatalf("second attempt: got %d want %d (%v)", status, StatusReplayed, err)
				}
			}
		})
	}
}

func TestVerifierRejectsUnknownAndRevoked(t *testing.T) {
	vf, now := loadVectors(t)
	var valid vectorCase
	for _, tc := range vf.Cases {
		if tc.ID == "valid" {
			valid = tc
		}
	}
	keys := NewMemoryKeys()
	key, err := hex.DecodeString(vf.Keys["alpha"])
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(keys)
	v.Now = func() time.Time { return now }
	req := Request{NodeID: valid.Node, Timestamp: valid.Timestamp, Nonce: valid.Nonce, Signature: valid.Signature, Body: []byte(valid.Body)}
	if status, _, _ := v.Verify(context.Background(), req); status != StatusUnauthorized {
		t.Fatalf("unknown node: got %d", status)
	}
	if err := keys.Set(valid.Node, key); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := v.Verify(context.Background(), req); status != StatusAccepted {
		t.Fatalf("registered node: got %d", status)
	}
	keys.Revoke(valid.Node)
	req.Nonce = "0" + valid.Nonce[1:]
	if status, _, _ := v.Verify(context.Background(), req); status != StatusUnauthorized {
		t.Fatalf("revoked node: got %d", status)
	}
}

func TestNonceCapacityRejectsInsteadOfEvicting(t *testing.T) {
	store := NewNonceStore(5*time.Minute, 2)
	now := time.Unix(1768464010, 0).UTC()
	if err := store.Accept("node-alpha", "a", now); err != nil {
		t.Fatal(err)
	}
	if err := store.Accept("node-alpha", "b", now); err != nil {
		t.Fatal(err)
	}
	if err := store.Accept("node-alpha", "c", now); err != ErrNonceCapacity {
		t.Fatalf("full store: got %v", err)
	}
	if store.Len() != 2 {
		t.Fatalf("capacity evicted live entries: %d", store.Len())
	}
	if err := store.Accept("node-alpha", "a", now); err != ErrReplayNonce {
		t.Fatalf("replay: got %v", err)
	}
	if err := store.Accept("node-alpha", "c", now.Add(6*time.Minute)); err != nil {
		t.Fatalf("expired entries were not purged: %v", err)
	}
}

func TestVerifierRejectsTrailingAndOversized(t *testing.T) {
	vf, now := loadVectors(t)
	v := newTestVerifier(t, vf, now)
	key, _ := hex.DecodeString(vf.Keys["alpha"])
	body := []byte(`{"schema":1}` + " ")
	sig := protocol.Sign(key, "1768464000", "ff", "node-alpha", body)
	status, _, _ := v.Verify(context.Background(), Request{NodeID: "node-alpha", Timestamp: "1768464000", Nonce: "ff", Signature: sig, Body: body})
	if status != StatusMalformed {
		t.Fatalf("trailing data: got %d", status)
	}
	huge := make([]byte, protocol.MaxBodyBytes+1)
	status, _, _ = v.Verify(context.Background(), Request{NodeID: "node-alpha", Timestamp: "1768464000", Nonce: "ff", Signature: sig, Body: huge})
	if status != StatusTooLarge {
		t.Fatalf("oversized: got %d", status)
	}
}
