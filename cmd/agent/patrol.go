package main

// Patrol files are written by a root-owned local timer and re-read here. The
// agent never runs the timer, never executes a command and never widens its own
// privileges: it opens two fixed, size-bounded regular files inside the
// configured directory and nothing else.
//
// A missing, oversized or malformed file costs that section only. The 15s
// sample always goes out, because a broken digest must never become a gap in
// telemetry.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

const (
	patrolFastFile     = "fast.json"
	patrolDailyFile    = "daily.json"
	patrolSecurityFile = "security.json"

	// patrolErrorLogGap and patrolAbsentLogGap keep a broken producer from
	// flooding the journal once every 15 seconds.
	patrolErrorLogGap  = 5 * time.Minute
	patrolAbsentLogGap = time.Hour
)

var errPatrolAbsent = errors.New("patrol file not present")

// PatrolReader loads the two sections. It is safe for concurrent use even
// though the sampler is single-flight today.
type PatrolReader struct {
	dir  string
	logf func(format string, args ...any)

	mu       sync.Mutex
	lastSeen map[string]time.Time
}

// NewPatrolReader returns a reader for dir. An empty dir disables patrol
// entirely, which is the default for agents that do not run the timer.
func NewPatrolReader(dir string, logf func(format string, args ...any)) *PatrolReader {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &PatrolReader{dir: dir, logf: logf, lastSeen: make(map[string]time.Time)}
}

// Enabled reports whether patrol collection is configured.
func (r *PatrolReader) Enabled() bool { return r != nil && r.dir != "" }

// Read loads whichever sections are currently valid. It returns nil when
// neither is available, so the report carries no patrol object at all.
func (r *PatrolReader) Read(now time.Time) *protocol.Patrol {
	if !r.Enabled() {
		return nil
	}
	var patrol protocol.Patrol
	if raw, err := readBoundedRegular(filepath.Join(r.dir, patrolFastFile), protocol.PatrolFastMaxBytes); err != nil {
		r.note("fast", err, now)
	} else if section, err := protocol.ParsePatrolFast(raw); err != nil {
		r.note("fast", err, now)
	} else {
		patrol.Fast = section
	}
	if raw, err := readBoundedRegular(filepath.Join(r.dir, patrolDailyFile), protocol.PatrolDailyMaxBytes); err != nil {
		r.note("daily", err, now)
	} else if section, err := protocol.ParsePatrolDaily(raw); err != nil {
		r.note("daily", err, now)
	} else {
		patrol.Daily = section
	}
	// Security is separate from fast and daily: it is the only section that
	// carries addresses, so it is read, validated and trimmed on its own.
	if raw, err := readBoundedRegular(filepath.Join(r.dir, patrolSecurityFile), protocol.SecurityFileMaxBytes); err != nil {
		r.note("security", err, now)
	} else if section, err := protocol.ParseSecurityFile(raw); err != nil {
		r.note("security", err, now)
	} else {
		patrol.Security = section.Normalize(protocol.PatrolSecurityMaxBytes)
	}
	if patrol.Fast == nil && patrol.Daily == nil && patrol.Security == nil {
		return nil
	}
	return &patrol
}

// note logs a problem at most once per gap, per kind and class. It never
// includes file contents: a malformed digest may hold anything.
func (r *PatrolReader) note(kind string, err error, now time.Time) {
	gap := patrolErrorLogGap
	class := "error"
	if errors.Is(err, errPatrolAbsent) {
		gap = patrolAbsentLogGap
		class = "absent"
	}
	key := kind + "/" + class
	r.mu.Lock()
	last, seen := r.lastSeen[key]
	if seen && now.Sub(last) < gap {
		r.mu.Unlock()
		return
	}
	r.lastSeen[key] = now
	r.mu.Unlock()
	r.logf("patrol %s: %v (further %s reports suppressed for %s)", kind, err, class, gap)
}

// readBoundedRegular reads a regular file of at most max bytes. Anything else
// (directory, FIFO, symlink, device) is refused before opening, so a hostile
// or accidental file cannot block the sampler.
func readBoundedRegular(path string, max int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errPatrolAbsent
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Re-check the opened descriptor: Lstat and Open are separate steps.
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), max)
	}
	return raw, nil
}
