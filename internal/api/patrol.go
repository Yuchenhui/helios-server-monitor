package api

// Patrol snapshots are read-only for the console. There is no route that
// writes them: they can only arrive inside a signed report.

import (
	"net/http"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
)

// handlePatrol returns the newest stored patrol section per node and kind.
// Freshness is not decided here: each section carries its own observed_at and
// the console applies the fast/daily windows, because the two differ by three
// orders of magnitude.
func (s *Server) handlePatrol(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	snapshots, err := s.cfg.Store.PatrolLatest(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"now":   s.cfg.Now().UTC(),
		"nodes": snapshots,
	})
}
