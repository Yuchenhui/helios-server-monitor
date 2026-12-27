package api

import (
	"errors"
	"net/http"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// handleLatest returns the newest observation for one node plus the status
// derived from exactly that record, so a detail page and the fleet list agree
// on freshness.
func (s *Server) handleLatest(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	nodeID := r.URL.Query().Get("node")
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node is required")
		return
	}
	sample, err := s.cfg.Store.Latest(r.Context(), nodeID)
	if errors.Is(err, storage.ErrNoSample) {
		body := s.thresholds()
		body["node_id"] = nodeID
		body["observed_at"] = nil
		body["metrics"] = []any{}
		body["state"] = storage.StateNever
		body["late_backfill"] = false
		body["clock_skew"] = false
		writeJSON(w, http.StatusOK, body)
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	status, err := s.cfg.Store.NodeStatus(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	body := s.thresholds()
	body["node_id"] = nodeID
	body["sample_id"] = sample.SampleID
	body["observed_at"] = sample.ObservedAt
	body["received_at"] = sample.ReceivedAt
	body["collector_version"] = sample.Collector
	body["metrics"] = sample.Metrics
	body["state"] = status.State
	body["stale"] = status.Stale
	body["late_backfill"] = status.LateBackfill
	body["clock_skew"] = status.ClockSkew
	body["observed_age_secs"] = status.ObservedAge
	body["received_age_secs"] = status.ReceivedAge
	writeJSON(w, http.StatusOK, body)
}
