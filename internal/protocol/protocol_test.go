package protocol

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vectorFile struct {
	Keys  map[string]string `json:"keys"`
	Cases []vectorCase      `json:"cases"`
}

type vectorCase struct {
	ID           string `json:"id"`
	Description  string `json:"description"`
	Node         string `json:"node"`
	Timestamp    string `json:"timestamp"`
	Nonce        string `json:"nonce"`
	Key          string `json:"key"`
	Body         string `json:"body"`
	Signature    string `json:"signature"`
	ExpectStatus int    `json:"expect_status"`
	Replay       bool   `json:"replay"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../docs/test-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(vf.Cases) < 6 {
		t.Fatalf("expected at least 6 vectors, got %d", len(vf.Cases))
	}
	return vf
}

func TestVectorsReproduceSignatures(t *testing.T) {
	vf := loadVectors(t)
	for _, tc := range vf.Cases {
		if tc.ID == "oversized-body" || tc.ID == "bad-signature" || tc.ID == "tampered-body" {
			continue // intentionally not a valid signature for the body in the case
		}
		key, err := hex.DecodeString(vf.Keys[tc.Key])
		if err != nil {
			t.Fatalf("%s: bad key: %v", tc.ID, err)
		}
		got := Sign(key, tc.Timestamp, tc.Nonce, tc.Node, []byte(tc.Body))
		if got != tc.Signature {
			t.Errorf("%s: canonical signature drift\n got %s\nwant %s", tc.ID, got, tc.Signature)
		}
		if err := Verify(key, tc.Signature, tc.Timestamp, tc.Nonce, tc.Node, []byte(tc.Body)); err != nil {
			t.Errorf("%s: verify: %v", tc.ID, err)
		}
	}
}

func TestVectorsParse(t *testing.T) {
	vf := loadVectors(t)
	for _, tc := range vf.Cases {
		report, err := Parse([]byte(tc.Body))
		switch tc.ID {
		case "oversized-body":
			if err == nil {
				t.Errorf("oversized body parsed")
			}
		case "malformed-json":
			if err == nil {
				t.Errorf("malformed body parsed")
			}
		case "tampered-body":
			if err != nil {
				t.Fatalf("tampered body is still well formed: %v", err)
			}
			if report.Metrics[0].Value != 92.5 {
				t.Errorf("unexpected value %v", report.Metrics[0].Value)
			}
		default:
			if err != nil {
				t.Fatalf("%s: %v", tc.ID, err)
			}
			if len(report.Metrics) == 0 {
				t.Errorf("%s: no metrics", tc.ID)
			}
		}
	}
}

func TestParseRejectsUnknownAndMissing(t *testing.T) {
	base := `{"schema":1,"node_id":"node-alpha","sample_id":"0123456789abcdef0123456789abcdef",` +
		`"observed_at":"2026-01-15T08:00:00Z","collector_version":"0.1.0",` +
		`"metrics":[{"name":"cpu.pct","unit":"pct","dims":{"mode":"total"},"value":1,"available":true}]}`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	cases := map[string]string{
		"unknown field":  `"extra":1,`,
		"unknown metric": `{"name":"gpu.pct","unit":"pct","value":1,"available":true}`,
		"wrong unit":     `{"name":"cpu.pct","unit":"bytes","dims":{"mode":"total"},"value":1,"available":true}`,
		"missing dim":    `{"name":"cpu.pct","unit":"pct","value":1,"available":true}`,
		"negative value": `{"name":"cpu.pct","unit":"pct","dims":{"mode":"total"},"value":-1,"available":true}`,
		"nan value":      `{"name":"cpu.pct","unit":"pct","dims":{"mode":"total"},"value":1e9999,"available":true}`,
	}
	for name, metric := range cases {
		var body string
		if name == "unknown field" {
			body = `{"schema":1,` + metric + `"node_id":"node-alpha","sample_id":"0123456789abcdef0123456789abcdef",` +
				`"observed_at":"2026-01-15T08:00:00Z","collector_version":"0.1.0","metrics":[]}`
		} else {
			body = `{"schema":1,"node_id":"node-alpha","sample_id":"0123456789abcdef0123456789abcdef",` +
				`"observed_at":"2026-01-15T08:00:00Z","collector_version":"0.1.0","metrics":[` + metric + `]}`
		}
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRequiresUTC(t *testing.T) {
	body := `{"schema":1,"node_id":"node-alpha","sample_id":"0123456789abcdef0123456789abcdef",` +
		`"observed_at":"2026-01-15T08:00:00+01:00","collector_version":"0.1.0",` +
		`"metrics":[{"name":"uptime.s","unit":"seconds","value":1,"available":true}]}`
	if _, err := Parse([]byte(body)); err == nil {
		t.Fatal("non-UTC observation accepted")
	}
}
