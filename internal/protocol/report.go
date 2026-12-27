// Package protocol defines the versioned wire contract for node reports.
//
// One authenticated POST carries one observation. The contract has no field
// that can instruct an agent to do work: agents send, servers acknowledge.
package protocol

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

const (
	// SchemaVersion is the only report schema this build accepts.
	SchemaVersion = 1

	// Method and Path are fixed because both are inside the signed string.
	Method = "POST"
	Path   = "/api/v1/reports"

	// HeaderNode, HeaderTimestamp, HeaderNonce and HeaderSignature carry the
	// authenticated envelope around the raw body.
	HeaderNode      = "X-Helios-Node"
	HeaderTimestamp = "X-Helios-Timestamp"
	HeaderNonce     = "X-Helios-Nonce"
	HeaderSignature = "X-Helios-Signature"

	// MaxBodyBytes bounds the raw request body before any parsing.
	MaxBodyBytes = 64 << 10

	// MaxMetrics bounds one report so a single body cannot exhaust storage.
	MaxMetrics = 1024
)

var (
	nodeIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)
	sampleIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelPattern    = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
)

// Metric is one measurement. Unavailable measurements carry no value and must
// never be rendered as zero.
type Metric struct {
	Name      string            `json:"name"`
	Unit      string            `json:"unit"`
	Dims      map[string]string `json:"dims,omitempty"`
	Value     float64           `json:"value"`
	Available bool              `json:"available"`
}

// Report is one observation from one node.
type Report struct {
	Schema     int       `json:"schema"`
	NodeID     string    `json:"node_id"`
	SampleID   string    `json:"sample_id"`
	ObservedAt time.Time `json:"observed_at"`
	Collector  string    `json:"collector_version"`
	Metrics    []Metric  `json:"metrics"`
	// Patrol is optional: agents without a patrol directory omit it entirely,
	// and older agents never send it. The server keeps working either way.
	Patrol *Patrol `json:"patrol,omitempty"`
}

type metricSpec struct {
	unit string
	dims map[string][]string // nil value list means a free-form label
}

var metricSpecs = map[string]metricSpec{
	"cpu.pct": {unit: "pct", dims: map[string][]string{
		"mode": {"total", "user", "system", "iowait", "idle", "steal"},
	}},
	// mem.used is the original memory surface. It stays accepted so old agents
	// keep working; new agents also send the complete mem.bytes set.
	"mem.used": {unit: "bytes", dims: map[string][]string{
		"measure": {"used", "cache", "swap_used"},
	}},
	"mem.bytes": {unit: "bytes", dims: map[string][]string{
		"measure": {"total", "available", "free", "used", "cache", "buffers", "swap_total", "swap_used", "swap_free"},
	}},
	"disk.used.pct": {unit: "pct", dims: map[string][]string{"mount": nil}},
	"disk.bytes": {unit: "bytes", dims: map[string][]string{
		"mount":   nil,
		"measure": {"total", "used", "free", "avail"},
	}},
	"disk.inodes": {unit: "count", dims: map[string][]string{
		"mount":   nil,
		"measure": {"total", "used", "free"},
	}},
	"disk.inodes.pct": {unit: "pct", dims: map[string][]string{"mount": nil}},
	"disk.io": {unit: "bytes_per_second", dims: map[string][]string{
		"device":    nil,
		"direction": {"read", "write"},
	}},
	"net.rx": {unit: "bytes_per_second", dims: map[string][]string{"interface": nil}},
	"net.tx": {unit: "bytes_per_second", dims: map[string][]string{"interface": nil}},
	"net.bytes": {unit: "bytes", dims: map[string][]string{
		"interface": nil,
		"direction": {"rx", "tx"},
	}},
	"net.drops": {unit: "count", dims: map[string][]string{
		"interface": nil,
		"direction": {"rx", "tx"},
	}},
	"net.tcp": {unit: "count", dims: map[string][]string{
		"measure": {"retrans_segs", "out_segs"},
	}},
	"net.tcp.retrans.pct": {unit: "pct"},
	"load.avg":            {unit: "count", dims: map[string][]string{"window": {"1", "5", "15"}}},
	"psi.avg": {unit: "pct", dims: map[string][]string{
		"resource": {"cpu", "memory", "io"},
		"scope":    {"some", "full"},
		"window":   {"10", "60", "300"},
	}},
	// cgroup metrics describe the agent's own cgroup only. Per-container
	// coverage is deliberately out of scope: it would need privileged reads.
	"cgroup.mem": {unit: "bytes", dims: map[string][]string{"scope": {"self"}}},
	"cgroup.cpu": {unit: "seconds", dims: map[string][]string{"scope": {"self"}}},
	"uptime.s":   {unit: "seconds"},
	"service.state": {unit: "state", dims: map[string][]string{
		"service": nil,
	}},
	"service.latency": {unit: "milliseconds", dims: map[string][]string{
		"service": nil,
	}},
}

// Parse decodes and validates a report body. Unknown fields, unknown metrics
// and wrong units are rejected rather than guessed at.
func Parse(body []byte) (*Report, error) {
	if len(body) > MaxBodyBytes {
		return nil, fmt.Errorf("protocol: body too large: %d bytes", len(body))
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var rep Report
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("protocol: malformed report: %w", err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return nil, errors.New("protocol: trailing data after report")
	}
	if err := rep.Validate(); err != nil {
		return nil, err
	}
	return &rep, nil
}

// Validate checks shape only. Time-window and signature checks belong to the
// request verifier, which owns the clock.
func (r *Report) Validate() error {
	if r.Schema != SchemaVersion {
		return fmt.Errorf("protocol: unsupported schema %d", r.Schema)
	}
	if !nodeIDPattern.MatchString(r.NodeID) {
		return errors.New("protocol: invalid node id")
	}
	if !sampleIDPattern.MatchString(r.SampleID) {
		return errors.New("protocol: invalid sample id")
	}
	if r.Collector == "" || len(r.Collector) > 32 {
		return errors.New("protocol: invalid collector version")
	}
	if r.ObservedAt.IsZero() {
		return errors.New("protocol: missing observation time")
	}
	if r.ObservedAt.Location() != time.UTC {
		return errors.New("protocol: observation time must be UTC")
	}
	if len(r.Metrics) == 0 || len(r.Metrics) > MaxMetrics {
		return fmt.Errorf("protocol: metric count %d out of range", len(r.Metrics))
	}
	seen := make(map[string]bool, len(r.Metrics))
	for i := range r.Metrics {
		if err := validateMetric(&r.Metrics[i]); err != nil {
			return fmt.Errorf("protocol: metric %d: %w", i, err)
		}
		key := metricKey(r.Metrics[i])
		if seen[key] {
			return fmt.Errorf("protocol: duplicate metric %s", key)
		}
		seen[key] = true
	}
	if r.Patrol != nil {
		if err := r.Patrol.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func validateMetric(m *Metric) error {
	spec, ok := metricSpecs[m.Name]
	if !ok {
		return fmt.Errorf("unknown name %q", m.Name)
	}
	if m.Unit != spec.unit {
		return fmt.Errorf("%s must use unit %q", m.Name, spec.unit)
	}
	if len(m.Dims) != len(spec.dims) {
		return fmt.Errorf("%s requires dimensions %v", m.Name, specKeys(spec.dims))
	}
	for key, allowed := range spec.dims {
		value, ok := m.Dims[key]
		if !ok {
			return fmt.Errorf("%s missing dimension %q", m.Name, key)
		}
		if allowed == nil {
			if !labelPattern.MatchString(value) {
				return fmt.Errorf("%s dimension %q has an invalid label", m.Name, key)
			}
			continue
		}
		if !containsString(allowed, value) {
			return fmt.Errorf("%s dimension %q has unsupported value %q", m.Name, key, value)
		}
	}
	if !m.Available {
		return nil
	}
	if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) {
		return fmt.Errorf("%s value is not finite", m.Name)
	}
	if m.Value < 0 {
		return fmt.Errorf("%s value is negative", m.Name)
	}
	if m.Unit == "pct" && m.Value > 100 {
		return fmt.Errorf("%s value above 100 percent", m.Name)
	}
	if m.Name == "service.state" && m.Value != 0 && m.Value != 1 {
		return errors.New("service.state must be 0 or 1")
	}
	return nil
}

func metricKey(m Metric) string {
	key := m.Name
	for _, d := range []string{"mode", "measure", "mount", "device", "direction", "interface", "service", "window", "resource", "scope"} {
		if v, ok := m.Dims[d]; ok {
			key += "|" + d + "=" + v
		}
	}
	return key
}

func specKeys(dims map[string][]string) []string {
	keys := make([]string, 0, len(dims))
	for k := range dims {
		keys = append(keys, k)
	}
	return keys
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
