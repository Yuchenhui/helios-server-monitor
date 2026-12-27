package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// IngestResult reports what happened to one authenticated report.
type IngestResult int

const (
	// IngestAccepted means the sample was stored now.
	IngestAccepted IngestResult = iota
	// IngestDuplicate means the sample ID was already stored; nothing changed.
	IngestDuplicate
	// IngestReplay means the nonce was already used; the request was refused.
	IngestReplay
)

// RegisterNode stores a node credential. The key is never returned by any
// query this package exposes to the API layer.
func (s *Store) RegisterNode(ctx context.Context, nodeID string, key []byte) error {
	if len(key) != auth.KeySize {
		return fmt.Errorf("storage: node key must be %d bytes", auth.KeySize)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO node_keys (node_id, key, created_at) VALUES (?, ?, ?)
		 ON CONFLICT (node_id) DO UPDATE SET key = excluded.key, created_at = excluded.created_at`,
		nodeID, key, s.now().Unix())
	if err != nil {
		return fmt.Errorf("storage: register node: %w", err)
	}
	return nil
}

// RevokeNode deletes the credential; later reports fail authentication.
func (s *Store) RevokeNode(ctx context.Context, nodeID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM node_keys WHERE node_id = ?`, nodeID)
	if err != nil {
		return fmt.Errorf("storage: revoke node: %w", err)
	}
	return nil
}

// NodeKey implements auth.KeyStore.
func (s *Store) NodeKey(ctx context.Context, nodeID string) ([]byte, error) {
	var key []byte
	err := s.db.QueryRowContext(ctx, `SELECT key FROM node_keys WHERE node_id = ?`, nodeID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrUnknownNode
	}
	if err != nil {
		return nil, fmt.Errorf("storage: node key: %w", err)
	}
	return key, nil
}

// KnownNode reports whether a credential exists.
func (s *Store) KnownNode(ctx context.Context, nodeID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM node_keys WHERE node_id = ?`, nodeID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Ingest stores one authenticated report. The nonce and the sample commit in
// one transaction: a storage failure leaves neither behind, so the agent can
// retry; a replay or duplicate delivery is answered without writing twice.
func (s *Store) Ingest(ctx context.Context, nodeID, nonce string, nonceExpires, receivedAt time.Time, rep *protocol.Report) (IngestResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("storage: ingest begin: %w", err)
	}
	defer tx.Rollback()

	var seen int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM nonces WHERE node_id = ? AND nonce = ?`, nodeID, nonce).Scan(&seen)
	if err == nil {
		return IngestReplay, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("storage: nonce lookup: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO nonces (node_id, nonce, expires_at) VALUES (?, ?, ?)`,
		nodeID, nonce, nonceExpires.Unix()); err != nil {
		return 0, fmt.Errorf("storage: record nonce: %w", err)
	}

	var existing int64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM samples WHERE node_id = ? AND sample_id = ?`, nodeID, rep.SampleID).Scan(&existing)
	if err == nil {
		if err := tx.Commit(); err != nil {
			return 0, fmt.Errorf("storage: commit duplicate: %w", err)
		}
		return IngestDuplicate, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("storage: sample lookup: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO samples (node_id, sample_id, observed_at, received_at, collector, schema)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		nodeID, rep.SampleID, rep.ObservedAt.Unix(), receivedAt.Unix(), rep.Collector, rep.Schema)
	if err != nil {
		return 0, fmt.Errorf("storage: insert sample: %w", err)
	}
	row, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("storage: sample id: %w", err)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO metrics (sample_row, name, unit, dims, metric_key, value, available)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("storage: prepare metrics: %w", err)
	}
	defer stmt.Close()
	for _, m := range rep.Metrics {
		var value any
		if m.Available {
			value = m.Value
		}
		if _, err := stmt.ExecContext(ctx, row, m.Name, m.Unit, encodeDims(m.Dims), MetricKey(m), value, boolInt(m.Available)); err != nil {
			return 0, fmt.Errorf("storage: insert metric %s: %w", m.Name, err)
		}
	}
	// Patrol sections commit with the sample: either both are stored or
	// neither is, so a retry cannot leave a snapshot without its report.
	// Each kind keeps the newer observation independently.
	if rep.Patrol != nil {
		if rep.Patrol.Fast != nil {
			if err := upsertPatrol(ctx, tx, nodeID, "fast", rep.Patrol.Fast.ObservedAt.UTC(), receivedAt, rep.Patrol.Fast); err != nil {
				return 0, err
			}
		}
		if rep.Patrol.Daily != nil {
			if err := upsertPatrol(ctx, tx, nodeID, "daily", rep.Patrol.Daily.ObservedAt.UTC(), receivedAt, rep.Patrol.Daily); err != nil {
				return 0, err
			}
		}
		if rep.Patrol.Security != nil {
			if err := upsertSecurity(ctx, tx, nodeID, rep.Patrol.Security.ObservedAt.UTC(), receivedAt, rep.Patrol.Security); err != nil {
				return 0, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("storage: ingest commit: %w", err)
	}
	return IngestAccepted, nil
}

// MetricKey renders a stable key for a metric including its dimensions.
func MetricKey(m protocol.Metric) string {
	if len(m.Dims) == 0 {
		return m.Name
	}
	keys := make([]string, 0, len(m.Dims))
	for k := range m.Dims {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(m.Name)
	for _, k := range keys {
		b.WriteString("|")
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(m.Dims[k])
	}
	return b.String()
}

func encodeDims(dims map[string]string) string {
	if len(dims) == 0 {
		return "{}"
	}
	// json.Marshal sorts map keys, so the encoding is stable across runs.
	raw, err := json.Marshal(dims)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
