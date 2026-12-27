package storage

// Security snapshots hold the only full-address data in the database. They are
// kept per node, newest observation only, in their own table: they are not
// samples, they are not rolled up, and they are never joined into the fleet
// history.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// upsertSecurity stores one snapshot inside the ingest transaction. As with
// patrol, an older observation can never replace a newer one.
func upsertSecurity(ctx context.Context, tx *sql.Tx, nodeID string, observed, received time.Time, section *protocol.PatrolSecurity) error {
	payload, err := json.Marshal(section)
	if err != nil {
		return fmt.Errorf("storage: encode security snapshot: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO security_latest (node_id, observed_at, received_at, status, payload)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (node_id) DO UPDATE SET
	observed_at = excluded.observed_at,
	received_at = excluded.received_at,
	status      = excluded.status,
	payload     = excluded.payload
WHERE excluded.observed_at > security_latest.observed_at`,
		nodeID, observed.Unix(), received.Unix(), section.Status, string(payload))
	if err != nil {
		return fmt.Errorf("storage: record security snapshot: %w", err)
	}
	return nil
}

// SecuritySnapshot is the stored row. Payload still contains addresses; the
// API layer redacts before it leaves the process.
type SecuritySnapshot struct {
	NodeID     string          `json:"node_id"`
	ObservedAt time.Time       `json:"observed_at"`
	ReceivedAt time.Time       `json:"received_at"`
	Status     string          `json:"status"`
	Payload    json.RawMessage `json:"-"`
}

// Section decodes the stored payload.
func (s SecuritySnapshot) Section() (*protocol.PatrolSecurity, error) {
	var section protocol.PatrolSecurity
	if err := json.Unmarshal(s.Payload, &section); err != nil {
		return nil, fmt.Errorf("storage: stored security snapshot is corrupt: %w", err)
	}
	return &section, nil
}

// SecurityLatestAll returns every stored snapshot, ordered by node.
func (s *Store) SecurityLatestAll(ctx context.Context) ([]SecuritySnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT node_id, observed_at, received_at, status, payload
FROM security_latest
ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("storage: security latest: %w", err)
	}
	defer rows.Close()
	out := make([]SecuritySnapshot, 0, 8)
	for rows.Next() {
		var snap SecuritySnapshot
		var observed, received int64
		var payload string
		if err := rows.Scan(&snap.NodeID, &observed, &received, &snap.Status, &payload); err != nil {
			return nil, err
		}
		snap.ObservedAt = time.Unix(observed, 0).UTC()
		snap.ReceivedAt = time.Unix(received, 0).UTC()
		snap.Payload = json.RawMessage(payload)
		out = append(out, snap)
	}
	return out, rows.Err()
}

// SecurityLatest returns one node's snapshot. found is false when the node has
// never reported one, which is different from "no bans".
func (s *Store) SecurityLatest(ctx context.Context, nodeID string) (SecuritySnapshot, bool, error) {
	var snap SecuritySnapshot
	var observed, received int64
	var payload string
	err := s.db.QueryRowContext(ctx, `
SELECT node_id, observed_at, received_at, status, payload
FROM security_latest WHERE node_id = ?`, nodeID).
		Scan(&snap.NodeID, &observed, &received, &snap.Status, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return snap, false, nil
	}
	if err != nil {
		return snap, false, fmt.Errorf("storage: security for node: %w", err)
	}
	snap.ObservedAt = time.Unix(observed, 0).UTC()
	snap.ReceivedAt = time.Unix(received, 0).UTC()
	snap.Payload = json.RawMessage(payload)
	return snap, true, nil
}

// KnownNodes lists every node the console can show, including ones that only
// have a credential or an imported inspection.
func (s *Store) KnownNodes(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
WITH known AS (
    SELECT node_id FROM node_keys
    UNION
    SELECT node_id FROM samples
    UNION
    SELECT node_id FROM inspections
    UNION
    SELECT node_id FROM patrol_latest
    UNION
    SELECT node_id FROM security_latest
)
SELECT node_id FROM known ORDER BY node_id`)
	if err != nil {
		return nil, fmt.Errorf("storage: known nodes: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0, 8)
	for rows.Next() {
		var nodeID string
		if err := rows.Scan(&nodeID); err != nil {
			return nil, err
		}
		out = append(out, nodeID)
	}
	return out, rows.Err()
}

// hasTable reports whether a table exists. It exists so read-only callers can
// answer "no data yet" instead of failing on an older schema they must not
// migrate.
func (s *Store) hasTable(ctx context.Context, name string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage: table lookup: %w", err)
	}
	return true, nil
}
