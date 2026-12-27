// Package storage owns the SQLite schema, ingestion, aggregation and queries.
// One file, one writer, embedded migrations, no ORM.
package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver; no cgo, no external service
)

// Retention controls how long each resolution is kept.
type Retention struct {
	Raw    time.Duration
	Minute time.Duration
	Hour   time.Duration
}

// DefaultRetention matches the documented plan: 48h raw, 30d minute, 1y hour.
var DefaultRetention = Retention{
	Raw:    48 * time.Hour,
	Minute: 30 * 24 * time.Hour,
	Hour:   365 * 24 * time.Hour,
}

// Store is the only component that touches SQLite.
type Store struct {
	db     *sql.DB
	ret    Retention
	now    func() time.Time
	dbPath string
}

const schemaV1 = `
CREATE TABLE node_keys (
	node_id    TEXT PRIMARY KEY,
	key        BLOB NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE samples (
	id          INTEGER PRIMARY KEY,
	node_id     TEXT NOT NULL,
	sample_id   TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	received_at INTEGER NOT NULL,
	collector   TEXT NOT NULL,
	schema      INTEGER NOT NULL,
	UNIQUE (node_id, sample_id)
);
CREATE INDEX samples_observed ON samples (observed_at);

CREATE TABLE metrics (
	sample_row INTEGER NOT NULL REFERENCES samples (id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	unit       TEXT NOT NULL,
	dims       TEXT NOT NULL,
	metric_key TEXT NOT NULL,
	value      REAL,
	available  INTEGER NOT NULL
);
CREATE INDEX metrics_sample ON metrics (sample_row);
CREATE INDEX metrics_key ON metrics (metric_key);

CREATE TABLE nonces (
	node_id    TEXT NOT NULL,
	nonce      TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (node_id, nonce)
);

CREATE TABLE rollup_minute (
	bucket     INTEGER NOT NULL,
	node_id    TEXT NOT NULL,
	metric_key TEXT NOT NULL,
	name       TEXT NOT NULL,
	unit       TEXT NOT NULL,
	dims       TEXT NOT NULL,
	min        REAL NOT NULL,
	avg        REAL NOT NULL,
	max        REAL NOT NULL,
	count      INTEGER NOT NULL,
	PRIMARY KEY (bucket, node_id, metric_key)
);

CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
);

CREATE TABLE rollup_hour (
	bucket     INTEGER NOT NULL,
	node_id    TEXT NOT NULL,
	metric_key TEXT NOT NULL,
	name       TEXT NOT NULL,
	unit       TEXT NOT NULL,
	dims       TEXT NOT NULL,
	min        REAL NOT NULL,
	avg        REAL NOT NULL,
	max        REAL NOT NULL,
	count      INTEGER NOT NULL,
	PRIMARY KEY (bucket, node_id, metric_key)
);
`

// schemaV2 adds the daily inspection summary store. It is separate from the
// 15s sample tables: an inspection is a staged, sanitized digest, not telemetry.
const schemaV2 = `
CREATE TABLE inspections (
	id          INTEGER PRIMARY KEY,
	node_id     TEXT NOT NULL,
	observed_at INTEGER NOT NULL,
	imported_at INTEGER NOT NULL,
	source      TEXT NOT NULL,
	schema      INTEGER NOT NULL,
	total       INTEGER NOT NULL,
	pass        INTEGER NOT NULL,
	fail        INTEGER NOT NULL,
	unknown     INTEGER NOT NULL,
	UNIQUE (node_id, observed_at)
);

CREATE TABLE inspection_checks (
	inspection_id INTEGER NOT NULL REFERENCES inspections (id) ON DELETE CASCADE,
	check_id      TEXT NOT NULL,
	status        TEXT NOT NULL,
	value         REAL,
	unit          TEXT,
	PRIMARY KEY (inspection_id, check_id)
);
CREATE INDEX inspection_checks_id ON inspection_checks (check_id);
`

// schemaV3 adds the latest patrol snapshot per node and kind. It is additive:
// an existing database keeps every sample and inspection row.
const schemaV3 = `
CREATE TABLE patrol_latest (
	node_id     TEXT NOT NULL,
	kind        TEXT NOT NULL CHECK (kind IN ('fast', 'daily')),
	observed_at INTEGER NOT NULL,
	received_at INTEGER NOT NULL,
	payload     TEXT NOT NULL,
	PRIMARY KEY (node_id, kind)
);
`

// schemaV4 adds the newest ban-coverage snapshot per node. Addresses live
// here and nowhere else: never in patrol_latest, never in samples, never in a
// rollup, never in a log line.
const schemaV4 = `
CREATE TABLE security_latest (
	node_id     TEXT PRIMARY KEY,
	observed_at INTEGER NOT NULL,
	received_at INTEGER NOT NULL,
	status      TEXT NOT NULL,
	payload     TEXT NOT NULL
);
`

// migrations is an ordered list. Each entry is applied once, in its own
// transaction, so a partially applied upgrade cannot be marked done.
var migrations = []struct {
	version int
	sql     string
}{
	{1, schemaV1},
	{2, schemaV2},
	{3, schemaV3},
	{4, schemaV4},
}

// Open creates or opens the database, applies migrations and sets pragmas.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("storage: database path is required")
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("storage: create data directory: %w", err)
		}
	}
	dsn := "file:" + url.PathEscape(path) +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: open: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		db.Close()
		return nil, fmt.Errorf("storage: wal: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, ret: DefaultRetention, now: time.Now, dbPath: path}, nil
}

// OpenReadOnly opens an existing database without applying migrations and
// without creating anything. It is used by the local summary command, which
// must never modify the store it inspects.
func OpenReadOnly(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("storage: database path is required")
	}
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("storage: open read-only: %w", err)
	}
	dsn := "file:" + url.PathEscape(path) +
		"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: open read-only: %w", err)
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("storage: open read-only: %w", err)
	}
	return &Store{db: db, ret: DefaultRetention, now: time.Now, dbPath: path}, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	applied_at INTEGER NOT NULL
);`)
	if err != nil {
		return fmt.Errorf("storage: migrations table: %w", err)
	}
	var applied int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&applied); err != nil {
		return fmt.Errorf("storage: migration state: %w", err)
	}
	for _, m := range migrations {
		if m.version <= applied {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("storage: apply schema v%d: %w", m.version, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			m.version, time.Now().Unix()); err != nil {
			tx.Rollback()
			return fmt.Errorf("storage: record migration v%d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("storage: commit migration v%d: %w", m.version, err)
		}
	}
	return nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// SetRetention overrides the retention windows (used by tests and by future
// configuration).
func (s *Store) SetRetention(r Retention) { s.ret = r }

// SetNow overrides the clock (tests only).
func (s *Store) SetNow(f func() time.Time) { s.now = f }

// DB exposes the handle for maintenance tooling inside tests.
func (s *Store) DB() *sql.DB { return s.db }

// Ping verifies the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
