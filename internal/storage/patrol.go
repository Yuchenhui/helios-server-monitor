package storage

// Patrol snapshots are stored per node and per kind. They are not samples:
// they have no fixed cadence, they are never rolled up, and the newest
// observation per kind wins regardless of arrival order.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrUnknownPatrolKind guards the stored vocabulary.
var ErrUnknownPatrolKind = errors.New("storage: unknown patrol kind")

// upsertPatrol writes one section inside the caller's transaction. The
// conflict clause keeps the newer observation: a delayed packet carrying an
// older snapshot can never roll the stored view backwards.
func upsertPatrol(ctx context.Context, tx *sql.Tx, nodeID, kind string, observed, received time.Time, section any) error {
	if kind != "fast" && kind != "daily" {
		return ErrUnknownPatrolKind
	}
	if observed.IsZero() {
		return errors.New("storage: patrol section has no observation time")
	}
	payload, err := json.Marshal(section)
	if err != nil {
		return fmt.Errorf("storage: encode %s patrol: %w", kind, err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO patrol_latest (node_id, kind, observed_at, received_at, payload)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (node_id, kind) DO UPDATE SET
	observed_at = excluded.observed_at,
	received_at = excluded.received_at,
	payload     = excluded.payload
WHERE excluded.observed_at > patrol_latest.observed_at`,
		nodeID, kind, observed.Unix(), received.Unix(), string(payload))
	if err != nil {
		return fmt.Errorf("storage: record %s patrol: %w", kind, err)
	}
	return nil
}

// PatrolSnapshot is one node's stored sections. A nil section means the node
// has never sent that kind; consumers must render it as unknown, not as empty.
type PatrolSnapshot struct {
	NodeID string          `json:"node_id"`
	Fast   json.RawMessage `json:"fast"`
	Daily  json.RawMessage `json:"daily"`
}

// PatrolLatest returns every known node with whatever sections exist. One
// query feeds the whole fleet view, so the console never fans out per node.
func (s *Store) PatrolLatest(ctx context.Context) ([]PatrolSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
WITH known AS (
    SELECT node_id FROM node_keys
    UNION
    SELECT node_id FROM samples
    UNION
    SELECT node_id FROM inspections
    UNION
    SELECT node_id FROM patrol_latest
)
SELECT k.node_id, p.kind, p.payload
FROM known k
LEFT JOIN patrol_latest p ON p.node_id = k.node_id
ORDER BY k.node_id, p.kind`)
	if err != nil {
		return nil, fmt.Errorf("storage: patrol latest: %w", err)
	}
	defer rows.Close()

	out := make([]PatrolSnapshot, 0, 8)
	index := make(map[string]int)
	for rows.Next() {
		var nodeID string
		var kind sql.NullString
		var payload sql.NullString
		if err := rows.Scan(&nodeID, &kind, &payload); err != nil {
			return nil, err
		}
		position, ok := index[nodeID]
		if !ok {
			position = len(out)
			index[nodeID] = position
			out = append(out, PatrolSnapshot{NodeID: nodeID})
		}
		if !kind.Valid || !payload.Valid {
			continue
		}
		switch kind.String {
		case "fast":
			out[position].Fast = json.RawMessage(payload.String)
		case "daily":
			out[position].Daily = json.RawMessage(payload.String)
		}
	}
	return out, rows.Err()
}

// PatrolFor returns one node's sections; used by the detail view.
func (s *Store) PatrolFor(ctx context.Context, nodeID string) (PatrolSnapshot, error) {
	snapshot := PatrolSnapshot{NodeID: nodeID}
	rows, err := s.db.QueryContext(ctx,
		`SELECT kind, payload FROM patrol_latest WHERE node_id = ? ORDER BY kind`, nodeID)
	if err != nil {
		return snapshot, fmt.Errorf("storage: patrol for node: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, payload string
		if err := rows.Scan(&kind, &payload); err != nil {
			return snapshot, err
		}
		switch kind {
		case "fast":
			snapshot.Fast = json.RawMessage(payload)
		case "daily":
			snapshot.Daily = json.RawMessage(payload)
		}
	}
	return snapshot, rows.Err()
}
