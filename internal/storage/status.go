package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Freshness thresholds. Three missed 15s intervals is stale; a sample that
// arrived more than a minute after it was taken was carried by a backlog.
const (
	StaleAfter    = 45 * time.Second
	LateAfter     = 60 * time.Second
	SkewTolerance = 45 * time.Second
)

// Node states, in precedence order when several conditions hold.
const (
	StateNever = "never"
	StateStale = "stale"
	StateLate  = "late"
	StateFresh = "fresh"
)

// NodeStatus is the single source of truth for one node's freshness. It is
// derived from exactly one record: the newest observation by observed_at.
// Ageing an older backfill therefore cannot replace the state of a newer one.
type NodeStatus struct {
	NodeID       string    `json:"node_id"`
	State        string    `json:"state"`
	LastObserved time.Time `json:"last_observed,omitempty"`
	LastReceived time.Time `json:"last_received,omitempty"`
	Samples      int64     `json:"samples"`
	// ObservedAge and ReceivedAge are seconds; negative means the value is in
	// the future (clock skew), which is reported rather than clamped to zero.
	ObservedAge  int64 `json:"observed_age_secs"`
	ReceivedAge  int64 `json:"received_age_secs"`
	LateBackfill bool  `json:"late_backfill"`
	ClockSkew    bool  `json:"clock_skew"`
	Stale        bool  `json:"stale"`
}

// Evaluate applies the freshness rules to one record. now is the server clock.
//
//	no record                     -> never
//	receive age  > StaleAfter     -> stale  (the agent stopped reporting)
//	transport delay > LateAfter   -> late   (a backlog delivered it late)
//	observation age > StaleAfter  -> stale  (its own observation is old)
//	observation in the future     -> stale  (clock skew, never "fresh forever")
//	otherwise                     -> fresh
//
// Late backfill is also reported as an independent flag, because a node can be
// late on one record and fresh on the next.
func Evaluate(nodeID string, observed, received time.Time, samples int64, now time.Time) NodeStatus {
	status := NodeStatus{NodeID: nodeID, Samples: samples}
	if samples == 0 || observed.IsZero() || received.IsZero() {
		status.State = StateNever
		return status
	}
	status.LastObserved = observed
	status.LastReceived = received
	status.ObservedAge = int64(now.Sub(observed) / time.Second)
	status.ReceivedAge = int64(now.Sub(received) / time.Second)
	status.LateBackfill = received.Sub(observed) > LateAfter

	switch {
	case status.ReceivedAge > int64(StaleAfter/time.Second):
		status.State = StateStale
	case status.LateBackfill:
		status.State = StateLate
	case status.ObservedAge > int64(StaleAfter/time.Second):
		status.State = StateStale
	case status.ObservedAge < -int64(SkewTolerance/time.Second):
		status.State = StateStale
		status.ClockSkew = true
	default:
		status.State = StateFresh
	}
	status.Stale = status.State == StateStale
	return status
}

// NodeStatuses returns the status of every registered node, including nodes
// that have never reported. One SQL statement, so the fleet page cannot fan
// out into a query per node.
func (s *Store) NodeStatuses(ctx context.Context) ([]NodeStatus, error) {
	now := s.now().UTC()
	// A node is listed if it has a credential, a sample, or an imported
	// inspection. A staged digest for a host whose agent is not enrolled yet is
	// still visible: telemetry is "never", the inspection is not hidden.
	rows, err := s.db.QueryContext(ctx, `
WITH known AS (
    SELECT node_id FROM node_keys
    UNION
    SELECT node_id FROM samples
    UNION
    SELECT node_id FROM inspections
)
SELECT k.node_id,
       COALESCE(s.observed_at, 0),
       COALESCE(s.received_at, 0),
       COALESCE(c.total, 0)
FROM known k
LEFT JOIN samples s ON s.id = (
    SELECT id FROM samples x
    WHERE x.node_id = k.node_id
    ORDER BY x.observed_at DESC, x.id DESC
    LIMIT 1)
LEFT JOIN (SELECT node_id, COUNT(*) AS total FROM samples GROUP BY node_id) c
       ON c.node_id = k.node_id
ORDER BY k.node_id`)
	if err != nil {
		return nil, fmt.Errorf("storage: node statuses: %w", err)
	}
	defer rows.Close()
	out := make([]NodeStatus, 0, 8)
	for rows.Next() {
		var nodeID string
		var observed, received, samples int64
		if err := rows.Scan(&nodeID, &observed, &received, &samples); err != nil {
			return nil, err
		}
		var observedAt, receivedAt time.Time
		if observed > 0 {
			observedAt = time.Unix(observed, 0).UTC()
		}
		if received > 0 {
			receivedAt = time.Unix(received, 0).UTC()
		}
		out = append(out, Evaluate(nodeID, observedAt, receivedAt, samples, now))
	}
	return out, rows.Err()
}

// NodeStatus returns one node's status. sql.ErrNoRows-like semantics: a node
// that is not registered yields ErrNoSample so the API can answer 404.
func (s *Store) NodeStatus(ctx context.Context, nodeID string) (NodeStatus, error) {
	now := s.now().UTC()
	var known int
	if err := s.db.QueryRowContext(ctx, `
SELECT 1 FROM node_keys WHERE node_id = ?
UNION ALL SELECT 1 FROM samples WHERE node_id = ?
UNION ALL SELECT 1 FROM inspections WHERE node_id = ?
LIMIT 1`, nodeID, nodeID, nodeID).Scan(&known); err != nil {
		if err == sql.ErrNoRows {
			return NodeStatus{}, ErrUnknownNode
		}
		return NodeStatus{}, err
	}
	var observed, received, samples sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
SELECT s.observed_at, s.received_at, c.total
FROM (SELECT COUNT(*) AS total FROM samples WHERE node_id = ?) c
LEFT JOIN samples s ON s.id = (
    SELECT id FROM samples x WHERE x.node_id = ? ORDER BY x.observed_at DESC, x.id DESC LIMIT 1)`,
		nodeID, nodeID).Scan(&observed, &received, &samples)
	if err != nil {
		return NodeStatus{}, fmt.Errorf("storage: node status: %w", err)
	}
	var observedAt, receivedAt time.Time
	if observed.Valid {
		observedAt = time.Unix(observed.Int64, 0).UTC()
	}
	if received.Valid {
		receivedAt = time.Unix(received.Int64, 0).UTC()
	}
	count := int64(0)
	if samples.Valid {
		count = samples.Int64
	}
	return Evaluate(nodeID, observedAt, receivedAt, count, now), nil
}

// ErrUnknownNode means the node has no registered credential.
var ErrUnknownNode = fmt.Errorf("storage: unknown node")

// Overview is one fleet row: status plus the few values a summary card needs.
type Overview struct {
	NodeStatus
	Latest *LatestValues `json:"latest,omitempty"`
}

// LatestValues is the subset of the newest sample used by the fleet page. All
// fields are pointers: a metric that was not sent is absent, not zero.
type LatestValues struct {
	CPUPercent    *float64 `json:"cpu_pct"`
	MemUsedBytes  *float64 `json:"mem_used_bytes"`
	MemTotalBytes *float64 `json:"mem_total_bytes"`
	MemUsedPct    *float64 `json:"mem_used_pct"`
	DiskWorstPct  *float64 `json:"disk_worst_pct"`
	Load1         *float64 `json:"load1"`
	UptimeSeconds *float64 `json:"uptime_s"`
}

// Overviews builds the fleet view in a single pass over the newest sample of
// every node. Key metrics are selected by name/dimension in SQL, then folded
// in Go so the response shape stays explicit.
func (s *Store) Overviews(ctx context.Context) ([]Overview, error) {
	statuses, err := s.NodeStatuses(ctx)
	if err != nil {
		return nil, err
	}
	latest, err := s.latestValues(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Overview, 0, len(statuses))
	for _, status := range statuses {
		out = append(out, Overview{NodeStatus: status, Latest: latest[status.NodeID]})
	}
	return out, nil
}

func (s *Store) latestValues(ctx context.Context) (map[string]*LatestValues, error) {
	// The previous shape ran the "newest sample" subquery once per row of the
	// samples table, which turns into a scan of the whole history on a real
	// database. This one resolves one row per node first, materialised, and
	// only then reads the metrics through the sample_row index. Ties still go
	// to the larger id, and a backfilled older sample still loses.
	rows, err := s.db.QueryContext(ctx, `
WITH nodes AS MATERIALIZED (
  SELECT DISTINCT node_id FROM samples
),
latest AS MATERIALIZED (
  SELECT n.node_id AS node_id,
         (SELECT s.id FROM samples s
           WHERE s.node_id = n.node_id
           ORDER BY s.observed_at DESC, s.id DESC
           LIMIT 1) AS sample_row
  FROM nodes n
)
SELECT l.node_id, m.name, m.dims, m.value, m.available
FROM latest l
JOIN metrics m ON m.sample_row = l.sample_row
WHERE m.available = 1
  AND (m.name IN ('cpu.pct', 'uptime.s', 'disk.used.pct', 'load.avg')
       OR m.name IN ('mem.bytes', 'mem.used'))`)
	if err != nil {
		return nil, fmt.Errorf("storage: overview values: %w", err)
	}
	defer rows.Close()
	out := make(map[string]*LatestValues, 8)
	for rows.Next() {
		var nodeID, name, dimsJSON string
		var value float64
		var available int
		if err := rows.Scan(&nodeID, &name, &dimsJSON, &value, &available); err != nil {
			return nil, err
		}
		dims := map[string]string{}
		_ = json.Unmarshal([]byte(dimsJSON), &dims)
		v := out[nodeID]
		if v == nil {
			v = &LatestValues{}
			out[nodeID] = v
		}
		assignLatest(v, name, dims, value)
	}
	return out, rows.Err()
}

func assignLatest(v *LatestValues, name string, dims map[string]string, value float64) {
	take := func(target **float64) {
		if *target == nil {
			*target = &value
		}
	}
	switch name {
	case "cpu.pct":
		if dims["mode"] == "total" {
			take(&v.CPUPercent)
		}
	case "uptime.s":
		take(&v.UptimeSeconds)
	case "load.avg":
		if dims["window"] == "1" {
			take(&v.Load1)
		}
	case "disk.used.pct":
		if v.DiskWorstPct == nil || value > *v.DiskWorstPct {
			v.DiskWorstPct = &value
		}
	case "mem.bytes":
		switch dims["measure"] {
		case "total":
			take(&v.MemTotalBytes)
		case "used":
			take(&v.MemUsedBytes)
		}
	case "mem.used":
		// Legacy series, used only when the full mem.bytes set is absent.
		if dims["measure"] == "used" {
			take(&v.MemUsedBytes)
		}
	}
	if v.MemUsedBytes != nil && v.MemTotalBytes != nil && *v.MemTotalBytes > 0 {
		pct := *v.MemUsedBytes / *v.MemTotalBytes * 100
		v.MemUsedPct = &pct
	}
}
