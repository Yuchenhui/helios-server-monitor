package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	metaMinutesThrough = "rollup_minutes_through"
	metaHoursThrough   = "rollup_hours_through"
)

// PruneStats reports what one maintenance pass removed.
type PruneStats struct {
	RawSamples    int64 `json:"raw_samples"`
	MinuteBuckets int64 `json:"minute_buckets"`
	HourBuckets   int64 `json:"hour_buckets"`
	Nonces        int64 `json:"nonces"`
}

// Maintain rolls aggregates forward and then prunes, in that order, so a
// prune can never outrun a committed rollup.
func (s *Store) Maintain(ctx context.Context) error {
	now := s.now().UTC()
	if err := s.Rollup(ctx, now); err != nil {
		return err
	}
	if _, err := s.Prune(ctx, now); err != nil {
		return err
	}
	return nil
}

// Rollup recomputes minute and hour buckets. Recomputing is idempotent: each
// bucket is replaced by an aggregate of its own source rows.
func (s *Store) Rollup(ctx context.Context, now time.Time) error {
	if err := s.rollupMinutes(ctx, now); err != nil {
		return err
	}
	return s.rollupHours(ctx, now)
}

func (s *Store) rollupMinutes(ctx context.Context, now time.Time) error {
	end := now.UTC().Truncate(time.Minute)
	start := now.UTC().Add(-s.ret.Raw).Truncate(time.Minute)
	if watermark, err := s.meta(ctx, metaMinutesThrough); err == nil && watermark > 0 {
		if overlap := time.Unix(watermark, 0).Add(-15 * time.Minute); overlap.After(start) {
			start = overlap
		}
	}
	if !start.Before(end) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO rollup_minute (bucket, node_id, metric_key, name, unit, dims, min, avg, max, count)
SELECT (s.observed_at / 60) * 60, s.node_id, m.metric_key, m.name, m.unit, m.dims,
       MIN(m.value), AVG(m.value), MAX(m.value), COUNT(m.value)
FROM metrics m
JOIN samples s ON s.id = m.sample_row
WHERE m.available = 1 AND s.observed_at >= ? AND s.observed_at < ?
GROUP BY 1, s.node_id, m.metric_key
ON CONFLICT (bucket, node_id, metric_key) DO UPDATE SET
  min = excluded.min, avg = excluded.avg, max = excluded.max,
  count = excluded.count, name = excluded.name, unit = excluded.unit, dims = excluded.dims`,
		start.Unix(), end.Unix())
	if err != nil {
		return fmt.Errorf("storage: rollup minutes: %w", err)
	}
	return s.setMeta(ctx, metaMinutesThrough, end.Unix())
}

func (s *Store) rollupHours(ctx context.Context, now time.Time) error {
	end := now.UTC().Truncate(time.Hour)
	start := now.UTC().Add(-s.ret.Minute).Truncate(time.Hour)
	if watermark, err := s.meta(ctx, metaHoursThrough); err == nil && watermark > 0 {
		if overlap := time.Unix(watermark, 0).Add(-2 * time.Hour); overlap.After(start) {
			start = overlap
		}
	}
	if !start.Before(end) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO rollup_hour (bucket, node_id, metric_key, name, unit, dims, min, avg, max, count)
SELECT (bucket / 3600) * 3600, node_id, metric_key, name, unit, dims,
       MIN(min), SUM(avg * count) / SUM(count), MAX(max), SUM(count)
FROM rollup_minute
WHERE bucket >= ? AND bucket < ?
GROUP BY 1, node_id, metric_key
ON CONFLICT (bucket, node_id, metric_key) DO UPDATE SET
  min = excluded.min, avg = excluded.avg, max = excluded.max,
  count = excluded.count, name = excluded.name, unit = excluded.unit, dims = excluded.dims`,
		start.Unix(), end.Unix())
	if err != nil {
		return fmt.Errorf("storage: rollup hours: %w", err)
	}
	return s.setMeta(ctx, metaHoursThrough, end.Unix())
}

// Prune deletes data that has already been aggregated. Raw rows are removed
// only below the minute watermark, minute rows only below the hour watermark.
func (s *Store) Prune(ctx context.Context, now time.Time) (PruneStats, error) {
	var stats PruneStats
	now = now.UTC()

	minutes, err := s.meta(ctx, metaMinutesThrough)
	if err != nil {
		return stats, err
	}
	hours, err := s.meta(ctx, metaHoursThrough)
	if err != nil {
		return stats, err
	}

	if minutes > 0 {
		cutoff := now.Add(-s.ret.Raw).Unix()
		if guard := minutes - 120; guard < cutoff {
			cutoff = guard
		}
		if cutoff > 0 {
			res, err := s.db.ExecContext(ctx, `DELETE FROM samples WHERE observed_at < ?`, cutoff)
			if err != nil {
				return stats, fmt.Errorf("storage: prune samples: %w", err)
			}
			stats.RawSamples, _ = res.RowsAffected()
		}
	}
	if hours > 0 {
		cutoff := now.Add(-s.ret.Minute).Unix()
		if guard := hours; guard < cutoff {
			cutoff = guard
		}
		if cutoff > 0 {
			res, err := s.db.ExecContext(ctx, `DELETE FROM rollup_minute WHERE bucket < ?`, cutoff)
			if err != nil {
				return stats, fmt.Errorf("storage: prune minutes: %w", err)
			}
			stats.MinuteBuckets, _ = res.RowsAffected()
		}
	}
	hourCutoff := now.Add(-s.ret.Hour).Unix()
	if res, err := s.db.ExecContext(ctx, `DELETE FROM rollup_hour WHERE bucket < ?`, hourCutoff); err != nil {
		return stats, fmt.Errorf("storage: prune hours: %w", err)
	} else {
		stats.HourBuckets, _ = res.RowsAffected()
	}
	if res, err := s.db.ExecContext(ctx, `DELETE FROM nonces WHERE expires_at < ?`, now.Unix()); err != nil {
		return stats, fmt.Errorf("storage: prune nonces: %w", err)
	} else {
		stats.Nonces, _ = res.RowsAffected()
	}
	return stats, nil
}

func (s *Store) meta(ctx context.Context, key string) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("storage: read meta %s: %w", key, err)
	}
	return v, nil
}

func (s *Store) setMeta(ctx context.Context, key string, value int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO meta (key, value) VALUES (?, ?)
		 ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	if err != nil {
		return fmt.Errorf("storage: write meta %s: %w", key, err)
	}
	return nil
}
