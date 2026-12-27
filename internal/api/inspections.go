package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// handleInspections lists imported daily inspection summaries. This is a read
// path only: inspections enter the server through a local CLI, never HTTP.
func (s *Server) handleInspections(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	nodeID := r.URL.Query().Get("node")
	limit := 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = parsed
	}
	summaries, err := s.cfg.Store.Inspections(r.Context(), nodeID, limit)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"inspections": summaries,
		"note":        "Sanitized digest of permitted checks only; not a full host inspection.",
	})
}

func (s *Server) handleInspection(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	raw := r.PathValue("id")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid inspection id")
		return
	}
	record, err := s.cfg.Store.Inspection(r.Context(), id)
	if errors.Is(err, storage.ErrNoInspection) {
		writeError(w, http.StatusNotFound, "inspection not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"inspection": record,
		"note":       "Sanitized digest of permitted checks only; not a full host inspection.",
	})
}
