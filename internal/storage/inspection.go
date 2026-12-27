package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/inspection"
)

// ImportResult reports what an import changed. Skipped means the pair
// (node, observed_at) already existed and was left untouched.
type ImportResult struct {
	Inserted int `json:"inserted"`
	Skipped  int `json:"skipped"`
}

// ImportInspections stores sanitized summaries. It is idempotent per
// (node_id, observed_at): re-importing the same day is a no-op, and a later
// edit to the same day's file does not silently rewrite stored evidence.
func (s *Store) ImportInspections(ctx context.Context, summaries []inspection.Summary, source string, dryRun bool) (ImportResult, error) {
	var result ImportResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, fmt.Errorf("storage: import begin: %w", err)
	}
	defer tx.Rollback()

	insertStatement, err := tx.PrepareContext(ctx, `
INSERT INTO inspections (node_id, observed_at, imported_at, source, schema, total, pass, fail, unknown)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id, observed_at) DO NOTHING`)
	if err != nil {
		return result, fmt.Errorf("storage: prepare import: %w", err)
	}
	defer insertStatement.Close()
	checkStatement, err := tx.PrepareContext(ctx,
		`INSERT INTO inspection_checks (inspection_id, check_id, status, value, unit) VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return result, fmt.Errorf("storage: prepare checks: %w", err)
	}
	defer checkStatement.Close()

	now := s.now().UTC()
	for _, summary := range summaries {
		if err := summary.Validate(); err != nil {
			return result, fmt.Errorf("storage: invalid summary: %w", err)
		}
		totals := summary.Totals()
		res, err := insertStatement.ExecContext(ctx,
			summary.NodeID, summary.ObservedAt.Unix(), now.Unix(), source, summary.Schema,
			totals.Total, totals.Pass, totals.Fail, totals.Unknown)
		if err != nil {
			return result, fmt.Errorf("storage: insert inspection: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return result, fmt.Errorf("storage: insert inspection rows: %w", err)
		}
		if affected == 0 {
			result.Skipped++
			continue
		}
		id, err := res.LastInsertId()
		if err != nil {
			return result, fmt.Errorf("storage: inspection id: %w", err)
		}
		for _, check := range summary.Checks {
			var value any
			if check.Value != nil {
				value = *check.Value
			}
			var unit any
			if check.Unit != "" {
				unit = check.Unit
			}
			if _, err := checkStatement.ExecContext(ctx, id, check.ID, check.Status, value, unit); err != nil {
				return result, fmt.Errorf("storage: insert check %s: %w", check.ID, err)
			}
		}
		result.Inserted++
	}
	if dryRun {
		// Roll back so a rehearsal cannot leave rows behind.
		return result, nil
	}
	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("storage: import commit: %w", err)
	}
	return result, nil
}

// InspectionSummary is the list view of one imported daily inspection.
type InspectionSummary struct {
	ID         int64     `json:"id"`
	NodeID     string    `json:"node_id"`
	ObservedAt time.Time `json:"observed_at"`
	ImportedAt time.Time `json:"imported_at"`
	Source     string    `json:"source"`
	Total      int       `json:"total"`
	Pass       int       `json:"pass"`
	Fail       int       `json:"fail"`
	Unknown    int       `json:"unknown"`
	// Coverage is the share of permitted checks present, so a three-check
	// digest is never mistaken for a complete inspection.
	Coverage float64 `json:"coverage_pct"`
}

// InspectionRecord is one inspection with its checks.
type InspectionRecord struct {
	InspectionSummary
	Checks []inspection.Check `json:"checks"`
}

func scanSummary(scan func(...any) error) (InspectionSummary, error) {
	var out InspectionSummary
	var observed, imported int64
	if err := scan(&out.ID, &out.NodeID, &observed, &imported, &out.Source,
		&out.Total, &out.Pass, &out.Fail, &out.Unknown); err != nil {
		return InspectionSummary{}, err
	}
	out.ObservedAt = time.Unix(observed, 0).UTC()
	out.ImportedAt = time.Unix(imported, 0).UTC()
	if permitted := len(inspection.CheckIDs()); permitted > 0 {
		out.Coverage = float64(out.Total) / float64(permitted) * 100
	}
	return out, nil
}

const inspectionColumns = `id, node_id, observed_at, imported_at, source, total, pass, fail, unknown`

// Inspections lists imported inspections for one node, newest first. An empty
// node means every node.
func (s *Store) Inspections(ctx context.Context, nodeID string, limit int) ([]InspectionSummary, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	var rows *sql.Rows
	var err error
	if nodeID == "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+inspectionColumns+` FROM inspections ORDER BY observed_at DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+inspectionColumns+` FROM inspections WHERE node_id = ? ORDER BY observed_at DESC LIMIT ?`,
			nodeID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("storage: list inspections: %w", err)
	}
	defer rows.Close()
	out := make([]InspectionSummary, 0, limit)
	for rows.Next() {
		summary, err := scanSummary(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, summary)
	}
	return out, rows.Err()
}

// Inspection returns one record with its checks.
func (s *Store) Inspection(ctx context.Context, id int64) (InspectionRecord, error) {
	summary, err := scanSummary(s.db.QueryRowContext(ctx,
		`SELECT `+inspectionColumns+` FROM inspections WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return InspectionRecord{}, ErrNoInspection
	}
	if err != nil {
		return InspectionRecord{}, fmt.Errorf("storage: inspection: %w", err)
	}
	record := InspectionRecord{InspectionSummary: summary, Checks: []inspection.Check{}}
	rows, err := s.db.QueryContext(ctx,
		`SELECT check_id, status, value, unit FROM inspection_checks WHERE inspection_id = ? ORDER BY check_id`, id)
	if err != nil {
		return InspectionRecord{}, fmt.Errorf("storage: inspection checks: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var check inspection.Check
		var value sql.NullFloat64
		var unit sql.NullString
		if err := rows.Scan(&check.ID, &check.Status, &value, &unit); err != nil {
			return InspectionRecord{}, err
		}
		if value.Valid {
			v := value.Float64
			check.Value = &v
		}
		if unit.Valid {
			check.Unit = unit.String
		}
		record.Checks = append(record.Checks, check)
	}
	return record, rows.Err()
}

// LatestInspections returns the newest inspection per node.
func (s *Store) LatestInspections(ctx context.Context) (map[string]InspectionSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT `+inspectionColumns+`
FROM inspections i
WHERE i.id = (SELECT x.id FROM inspections x WHERE x.node_id = i.node_id ORDER BY x.observed_at DESC, x.id DESC LIMIT 1)`)
	if err != nil {
		return nil, fmt.Errorf("storage: latest inspections: %w", err)
	}
	defer rows.Close()
	out := make(map[string]InspectionSummary, 8)
	for rows.Next() {
		summary, err := scanSummary(rows.Scan)
		if err != nil {
			return nil, err
		}
		out[summary.NodeID] = summary
	}
	return out, rows.Err()
}

// ErrNoInspection means the record does not exist.
var ErrNoInspection = errors.New("storage: inspection not found")
