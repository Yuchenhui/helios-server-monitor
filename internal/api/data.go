package api

import (
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

// nodeView is one fleet row. The status fields come from storage.Evaluate, so
// the list, the overview and the detail page cannot disagree about freshness.
type nodeView struct {
	NodeID       string     `json:"node_id"`
	State        string     `json:"state"`
	Stale        bool       `json:"stale"`
	LateBackfill bool       `json:"late_backfill"`
	ClockSkew    bool       `json:"clock_skew"`
	LastReceived *time.Time `json:"last_received"`
	LastObserved *time.Time `json:"last_observed"`
	ObservedAge  int64      `json:"observed_age_secs"`
	ReceivedAge  int64      `json:"received_age_secs"`
	Samples      int64      `json:"samples"`
}

func newView(status storage.NodeStatus) nodeView {
	view := nodeView{
		NodeID:       status.NodeID,
		State:        status.State,
		Stale:        status.Stale,
		LateBackfill: status.LateBackfill,
		ClockSkew:    status.ClockSkew,
		ObservedAge:  status.ObservedAge,
		ReceivedAge:  status.ReceivedAge,
		Samples:      status.Samples,
	}
	if !status.LastReceived.IsZero() {
		received := status.LastReceived
		view.LastReceived = &received
	}
	if !status.LastObserved.IsZero() {
		observed := status.LastObserved
		view.LastObserved = &observed
	}
	return view
}

// thresholds is the shared rule block. It is returned with every list response
// so a client can keep ageing values locally between events.
func (s *Server) thresholds() map[string]any {
	return map[string]any{
		"stale_after_secs":    int(storage.StaleAfter / time.Second),
		"late_after_secs":     int(storage.LateAfter / time.Second),
		"skew_tolerance_secs": int(storage.SkewTolerance / time.Second),
	}
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	statuses, err := s.cfg.Store.NodeStatuses(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	views := make([]nodeView, 0, len(statuses))
	for _, status := range statuses {
		views = append(views, newView(status))
	}
	body := s.thresholds()
	body["now"] = s.cfg.Now().UTC()
	body["nodes"] = views
	writeJSON(w, http.StatusOK, body)
}

// overviewView adds the few latest values a summary card needs.
type overviewView struct {
	nodeView
	Asset      *Asset                     `json:"asset,omitempty"`
	Latest     *storage.LatestValues      `json:"latest"`
	Inspection *storage.InspectionSummary `json:"inspection"`
}

// handleOverview answers the whole fleet in one request: status, key values and
// the newest daily inspection per node. The console must not fan out into one
// request per node to paint a list.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	rows, err := s.cfg.Store.Overviews(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	inspections, err := s.cfg.Store.LatestInspections(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	views := make([]overviewView, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		view := overviewView{nodeView: newView(row.NodeStatus), Latest: row.Latest}
		seen[row.NodeID] = true
		if asset, ok := s.cfg.Inventory[row.NodeID]; ok {
			view.Asset = &asset
		}
		if record, ok := inspections[row.NodeID]; ok {
			copied := record
			view.Inspection = &copied
		}
		views = append(views, view)
	}
	// An inventory entry is not a credential and never authorizes a report.
	for id, asset := range s.cfg.Inventory {
		if !seen[id] {
			views = append(views, overviewView{
				nodeView: nodeView{NodeID: id, State: storage.StateNever},
				Asset:    &asset,
			})
		}
	}
	sort.Slice(views, func(i, j int) bool { return views[i].NodeID < views[j].NodeID })
	body := s.thresholds()
	body["now"] = s.cfg.Now().UTC()
	body["nodes"] = views
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	nodeID := r.URL.Query().Get("node")
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node is required")
		return
	}
	metrics, err := s.cfg.Store.Metrics(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": metrics})
}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	query := r.URL.Query()
	nodeID := query.Get("node")
	metricKey := query.Get("metric")
	if nodeID == "" || metricKey == "" {
		writeError(w, http.StatusBadRequest, "node and metric are required")
		return
	}
	to := s.cfg.Now().UTC()
	from := to.Add(-6 * time.Hour)
	if raw := query.Get("to"); raw != "" {
		sec, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid to")
			return
		}
		to = time.Unix(sec, 0).UTC()
	}
	if raw := query.Get("from"); raw != "" {
		sec, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid from")
			return
		}
		from = time.Unix(sec, 0).UTC()
	}
	series, err := s.cfg.Store.Series(r.Context(), nodeID, metricKey, from, to)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid range")
		return
	}
	writeJSON(w, http.StatusOK, series)
}
