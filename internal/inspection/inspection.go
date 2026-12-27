// Package inspection defines the sanitized daily-inspection summary: a staged
// digest imported by the server operator, never sent by the agent and never
// accepted over the network.
//
// The summary is a whitelist by construction. There is no free-text field, no
// hostname, no address, no path and no log excerpt; a check carries an ID from
// the fixed list below, a status, and optionally one number.
package inspection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"time"
)

// SchemaVersion is the only summary schema this build accepts.
const SchemaVersion = 1

// MaxChecks bounds one summary so an import cannot be used as a data dump.
const MaxChecks = 200

// Check statuses.
const (
	StatusPass    = "pass"
	StatusFail    = "fail"
	StatusUnknown = "unknown"
)

// nodeIDPattern is the same anonymous shape agents use: lowercase, digits and
// hyphens. It cannot express a hostname (dots), an address, or a path.
var nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)

// spec describes one permitted check.
type spec struct {
	unit          string
	requiresValue bool
	signed        bool // the only metric that may be negative
}

// checkSpecs is the complete permitted vocabulary. It is deliberately far
// smaller than a full host inspection: these are the aggregate signals that
// survive sanitization. A report covering only these is NOT a full inspection
// and must never be presented as one.
var checkSpecs = map[string]spec{
	"pkg.upgradable":   {unit: "count", requiresValue: true},
	"pkg.security":     {unit: "count", requiresValue: true},
	"pkg.held":         {unit: "count", requiresValue: true},
	"img.outdated":     {unit: "count", requiresValue: true},
	"img.critical_cve": {unit: "count", requiresValue: true},
	"cert.expiring":    {unit: "count", requiresValue: true},
	"backup.stale":     {unit: "count", requiresValue: true},
	"backup.last_age":  {unit: "hours", requiresValue: true},
	"sec.fail2ban":     {unit: "state"},
	"sec.sshd_config":  {unit: "state"},
	"repo.unreachable": {unit: "count", requiresValue: true},
	"svc.failed":       {unit: "count", requiresValue: true},
	"fs.disk_pressure": {unit: "count", requiresValue: true},
	"time.drift":       {unit: "seconds", requiresValue: true, signed: true},
}

// CheckIDs returns the permitted vocabulary in a stable order.
func CheckIDs() []string {
	order := []string{
		"pkg.upgradable", "pkg.security", "pkg.held",
		"img.outdated", "img.critical_cve",
		"cert.expiring",
		"backup.stale", "backup.last_age",
		"sec.fail2ban", "sec.sshd_config",
		"repo.unreachable", "svc.failed",
		"fs.disk_pressure", "time.drift",
	}
	return order
}

// Check is one permitted signal.
type Check struct {
	ID     string   `json:"id"`
	Status string   `json:"status"`
	Value  *float64 `json:"value,omitempty"`
	Unit   string   `json:"unit,omitempty"`
}

// Summary is one sanitized daily inspection for one anonymous node.
type Summary struct {
	Schema     int       `json:"schema"`
	NodeID     string    `json:"node_id"`
	ObservedAt time.Time `json:"observed_at"`
	Checks     []Check   `json:"checks"`
}

// Totals are computed from the checks actually present. Nothing here is a
// fixed expectation: an inspection that covers four checks reports four.
type Totals struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}

// Totals counts the statuses. A summary with no checks counts zero.
func (s Summary) Totals() Totals {
	t := Totals{Total: len(s.Checks)}
	for _, check := range s.Checks {
		switch check.Status {
		case StatusPass:
			t.Pass++
		case StatusFail:
			t.Fail++
		case StatusUnknown:
			t.Unknown++
		}
	}
	return t
}

// ParseFile decodes one summary object or an array of them. Unknown fields are
// rejected: a private detail must fail loudly rather than be silently stored.
func ParseFile(raw []byte) ([]Summary, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("inspection: empty file")
	}
	var summaries []Summary
	if trimmed[0] == '[' {
		if err := decodeStrict(trimmed, &summaries); err != nil {
			return nil, err
		}
	} else {
		var one Summary
		if err := decodeStrict(trimmed, &one); err != nil {
			return nil, err
		}
		summaries = []Summary{one}
	}
	if len(summaries) == 0 {
		return nil, errors.New("inspection: no summaries in file")
	}
	seen := make(map[string]bool, len(summaries))
	for i := range summaries {
		if err := summaries[i].Validate(); err != nil {
			return nil, fmt.Errorf("inspection: summary %d: %w", i, err)
		}
		key := summaries[i].NodeID + "|" + summaries[i].ObservedAt.UTC().Format(time.RFC3339)
		if seen[key] {
			return nil, fmt.Errorf("inspection: summary %d duplicates node and observation time", i)
		}
		seen[key] = true
	}
	return summaries, nil
}

func decodeStrict(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return fmt.Errorf("inspection: %w", err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return errors.New("inspection: trailing data after summary")
	}
	return nil
}

// Validate checks one summary against the whitelist.
func (s *Summary) Validate() error {
	if s.Schema != SchemaVersion {
		return fmt.Errorf("unsupported schema %d", s.Schema)
	}
	if !nodeIDPattern.MatchString(s.NodeID) {
		return errors.New("node id must be an anonymous label (lowercase, digits, hyphens)")
	}
	if s.ObservedAt.IsZero() {
		return errors.New("missing observed_at")
	}
	if s.ObservedAt.Location() != time.UTC {
		return errors.New("observed_at must be UTC")
	}
	if len(s.Checks) == 0 || len(s.Checks) > MaxChecks {
		return fmt.Errorf("check count %d out of range", len(s.Checks))
	}
	seen := make(map[string]bool, len(s.Checks))
	for i := range s.Checks {
		check := &s.Checks[i]
		if err := check.validate(); err != nil {
			return fmt.Errorf("check %d: %w", i, err)
		}
		if seen[check.ID] {
			return fmt.Errorf("duplicate check %q", check.ID)
		}
		seen[check.ID] = true
	}
	return nil
}

func (c *Check) validate() error {
	spec, ok := checkSpecs[c.ID]
	if !ok {
		return fmt.Errorf("unknown check id %q", c.ID)
	}
	switch c.Status {
	case StatusPass, StatusFail:
	case StatusUnknown:
		// An unknown check has no measurement; carrying a value would let a
		// number be read as a result.
		if c.Value != nil {
			return fmt.Errorf("%s: status unknown must not carry a value", c.ID)
		}
		return nil
	default:
		return fmt.Errorf("%s: status %q must be pass, fail or unknown", c.ID, c.Status)
	}
	if c.Unit != spec.unit {
		return fmt.Errorf("%s must use unit %q", c.ID, spec.unit)
	}
	if c.Value == nil {
		if spec.requiresValue {
			return fmt.Errorf("%s requires a value", c.ID)
		}
		return nil
	}
	if math.IsNaN(*c.Value) || math.IsInf(*c.Value, 0) {
		return fmt.Errorf("%s value is not finite", c.ID)
	}
	if *c.Value < 0 && !spec.signed {
		return fmt.Errorf("%s value is negative", c.ID)
	}
	if c.ID == "sec.fail2ban" || c.ID == "sec.sshd_config" {
		if *c.Value != 0 && *c.Value != 1 {
			return fmt.Errorf("%s value must be 0 or 1", c.ID)
		}
	}
	return nil
}
