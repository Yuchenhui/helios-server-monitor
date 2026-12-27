package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// NodeSummary is one row of the fleet list.
type NodeSummary struct {
	NodeID       string    `json:"node_id"`
	LastReceived time.Time `json:"last_received"`
	LastObserved time.Time `json:"last_observed"`
	Samples      int64     `json:"samples"`
}

// Nodes lists registered nodes, including ones that have never reported.
func (s *Store) Nodes(ctx context.Context) ([]NodeSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT k.node_id,
       COALESCE(MAX(s.received_at), 0),
       COALESCE(MAX(s.observed_at), 0),
       COUNT(s.id)
FROM node_keys k
LEFT JOIN samples s ON s.node_id = k.node_id
GROUP BY k.node_id
ORDER BY k.node_id`)
	if err != nil {
		return nil, fmt.Errorf("storage: list nodes: %w", err)
	}
	defer rows.Close()
	out := make([]NodeSummary, 0, 8)
	for rows.Next() {
		var n NodeSummary
		var received, observed int64
		if err := rows.Scan(&n.NodeID, &received, &observed, &n.Samples); err != nil {
			return nil, err
		}
		if received > 0 {
			n.LastReceived = time.Unix(received, 0).UTC()
		}
		if observed > 0 {
			n.LastObserved = time.Unix(observed, 0).UTC()
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MetricInfo describes one stored series for a node.
type MetricInfo struct {
	Key   string            `json:"key"`
	Name  string            `json:"name"`
	Unit  string            `json:"unit"`
	Dims  map[string]string `json:"dims"`
	Last  time.Time         `json:"last"`
	Count int64             `json:"count"`
}

// Metrics lists the series present in a node's newest sample, so a silent node
// still offers its last known metric selection instead of an empty list.
func (s *Store) Metrics(ctx context.Context, nodeID string) ([]MetricInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT m.metric_key, m.name, m.unit, m.dims, s.observed_at, 1
FROM metrics m
JOIN samples s ON s.id = m.sample_row
WHERE s.node_id = ?
  AND s.observed_at = (SELECT MAX(observed_at) FROM samples WHERE node_id = ?)
GROUP BY m.metric_key
ORDER BY m.name, m.metric_key`, nodeID, nodeID)
	if err != nil {
		return nil, fmt.Errorf("storage: list metrics: %w", err)
	}
	defer rows.Close()
	out := make([]MetricInfo, 0, 16)
	for rows.Next() {
		var m MetricInfo
		var dims string
		var last int64
		if err := rows.Scan(&m.Key, &m.Name, &m.Unit, &dims, &last, &m.Count); err != nil {
			return nil, err
		}
		m.Dims = map[string]string{}
		_ = json.Unmarshal([]byte(dims), &m.Dims)
		m.Last = time.Unix(last, 0).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// Point is one plotted value. Missing marks a sample where the source was
// unavailable, so the UI can draw a gap instead of a zero.
type Point struct {
	At      time.Time `json:"at"`
	Min     float64   `json:"min"`
	Avg     float64   `json:"avg"`
	Max     float64   `json:"max"`
	Count   int       `json:"count"`
	Missing bool      `json:"missing"`
}

// Series is one metric over a time range at a chosen resolution.
type Series struct {
	NodeID    string    `json:"node_id"`
	MetricKey string    `json:"metric_key"`
	Name      string    `json:"name"`
	Unit      string    `json:"unit"`
	Step      int64     `json:"step_seconds"`
	Source    string    `json:"source"`
	Points    []Point   `json:"points"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
}

// Series returns points for one metric. Resolution follows retention: raw
// samples inside the raw window, minute aggregates inside the minute window,
// hourly aggregates beyond that.
func (s *Store) Series(ctx context.Context, nodeID, metricKey string, from, to time.Time) (Series, error) {
	now := s.now().UTC()
	if to.IsZero() || to.After(now) {
		to = now
	}
	if from.IsZero() {
		from = to.Add(-6 * time.Hour)
	}
	if !from.Before(to) {
		return Series{}, fmt.Errorf("storage: invalid range")
	}
	out := Series{NodeID: nodeID, MetricKey: metricKey, From: from.UTC(), To: to.UTC(), Points: []Point{}}

	rawWindow := now.Add(-s.ret.Raw)
	minuteWindow := now.Add(-s.ret.Minute)
	switch {
	case !from.Before(rawWindow):
		return s.rawSeries(ctx, out, from, to)
	case !from.Before(minuteWindow):
		return s.rollupSeries(ctx, "rollup_minute", time.Minute, out, from, to)
	default:
		return s.rollupSeries(ctx, "rollup_hour", time.Hour, out, from, to)
	}
}

func (s *Store) rawSeries(ctx context.Context, out Series, from, to time.Time) (Series, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT s.observed_at, m.value, m.available, m.name, m.unit
FROM metrics m
JOIN samples s ON s.id = m.sample_row
WHERE s.node_id = ? AND m.metric_key = ? AND s.observed_at >= ? AND s.observed_at < ?
ORDER BY s.observed_at`, out.NodeID, out.MetricKey, from.Unix(), to.Unix()+1)
	if err != nil {
		return Series{}, fmt.Errorf("storage: raw series: %w", err)
	}
	defer rows.Close()
	out.Source = "raw"
	for rows.Next() {
		var at int64
		var value sql.NullFloat64
		var available int
		var name, unit string
		if err := rows.Scan(&at, &value, &available, &name, &unit); err != nil {
			return Series{}, err
		}
		out.Name, out.Unit = name, unit
		p := Point{At: time.Unix(at, 0).UTC(), Count: 1}
		if available == 0 || !value.Valid {
			p.Missing = true
		} else {
			p.Min, p.Avg, p.Max = value.Float64, value.Float64, value.Float64
		}
		out.Points = append(out.Points, p)
	}
	return out, rows.Err()
}

func (s *Store) rollupSeries(ctx context.Context, table string, step time.Duration, out Series, from, to time.Time) (Series, error) {
	query := fmt.Sprintf(`
SELECT bucket, min, avg, max, count, name, unit
FROM %s
WHERE node_id = ? AND metric_key = ? AND bucket >= ? AND bucket < ?
ORDER BY bucket`, table)
	rows, err := s.db.QueryContext(ctx, query, out.NodeID, out.MetricKey, from.Unix(), to.Unix()+1)
	if err != nil {
		return Series{}, fmt.Errorf("storage: rollup series: %w", err)
	}
	defer rows.Close()
	out.Source = table
	out.Step = int64(step / time.Second)
	for rows.Next() {
		var bucket int64
		var mn, avg, mx float64
		var count int
		var name, unit string
		if err := rows.Scan(&bucket, &mn, &avg, &mx, &count, &name, &unit); err != nil {
			return Series{}, err
		}
		out.Name, out.Unit = name, unit
		out.Points = append(out.Points, Point{
			At:    time.Unix(bucket, 0).UTC(),
			Min:   mn,
			Avg:   avg,
			Max:   mx,
			Count: count,
		})
	}
	return out, rows.Err()
}

// LatestSample is the newest stored observation for one node.
type LatestSample struct {
	SampleID   string            `json:"sample_id"`
	ObservedAt time.Time         `json:"observed_at"`
	ReceivedAt time.Time         `json:"received_at"`
	Collector  string            `json:"collector_version"`
	Metrics    []protocol.Metric `json:"metrics"`
}

// Latest returns the newest sample for a node, or sql.ErrNoRows wrapped as an
// error when the node has never reported.
func (s *Store) Latest(ctx context.Context, nodeID string) (LatestSample, error) {
	var out LatestSample
	var id, observed, received int64
	err := s.db.QueryRowContext(ctx, `
SELECT id, sample_id, observed_at, received_at, collector
FROM samples WHERE node_id = ? ORDER BY observed_at DESC LIMIT 1`, nodeID).
		Scan(&id, &out.SampleID, &observed, &received, &out.Collector)
	if errors.Is(err, sql.ErrNoRows) {
		return LatestSample{}, ErrNoSample
	}
	if err != nil {
		return LatestSample{}, fmt.Errorf("storage: latest sample: %w", err)
	}
	out.ObservedAt = time.Unix(observed, 0).UTC()
	out.ReceivedAt = time.Unix(received, 0).UTC()

	rows, err := s.db.QueryContext(ctx, `
SELECT name, unit, dims, value, available FROM metrics WHERE sample_row = ? ORDER BY name, dims`, id)
	if err != nil {
		return LatestSample{}, fmt.Errorf("storage: latest metrics: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var m protocol.Metric
		var dims string
		var value sql.NullFloat64
		var available int
		if err := rows.Scan(&m.Name, &m.Unit, &dims, &value, &available); err != nil {
			return LatestSample{}, err
		}
		m.Dims = map[string]string{}
		_ = json.Unmarshal([]byte(dims), &m.Dims)
		m.Available = available == 1 && value.Valid
		if m.Available {
			m.Value = value.Float64
		}
		out.Metrics = append(out.Metrics, m)
	}
	return out, rows.Err()
}

// ErrNoSample means the node has no stored observation.
var ErrNoSample = errors.New("storage: no sample for node")
