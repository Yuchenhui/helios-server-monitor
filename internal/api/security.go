package api

// Ban coverage is the only place the console handles full addresses. The JSON
// view redacts them; the text export is the single route that prints them, it
// is session-only, never cached, and it refuses to emit anything at all when
// the evidence is stale or incomplete. An empty file therefore always means
// "checked, nothing banned", never "we could not tell".

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
)

const (
	// SecuritySnapshotMaxAge bounds how old a ban snapshot may be before the
	// export refuses it. The timer runs every five minutes; three misses mean
	// the picture is no longer trustworthy.
	SecuritySnapshotMaxAge = 900 * time.Second

	// SecurityFutureTolerance bounds a clock that runs ahead of the server.
	SecurityFutureTolerance = 45 * time.Second
)

// securityView is one node in GET /api/v1/security.
type securityView struct {
	NodeID       string                     `json:"node_id"`
	Security     *protocol.RedactedSecurity `json:"security"`
	UniqueBanned *int                       `json:"unique_banned"`
	Exportable   bool                       `json:"exportable"`
}

// refusal describes why an export is not allowed.
type refusal struct {
	status int
	reason string
}

func refuse(status int, format string, args ...any) *refusal {
	return &refusal{status: status, reason: fmt.Sprintf(format, args...)}
}

// securityState is everything the two endpoints need about one node.
type securityState struct {
	status     storage.NodeStatus
	snapshot   *storage.SecuritySnapshot
	section    *protocol.PatrolSecurity
	exportable bool
	blocked    *refusal
}

// handleSecurity answers the fleet-wide, redacted view. Nodes that have never
// sent anything are listed too, with a null section, so a silent node is
// visible instead of absent.
func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	now := s.cfg.Now().UTC()
	states, err := s.securityStates(r.Context(), now)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	views := make([]securityView, 0, len(states))
	for _, state := range states {
		view := securityView{NodeID: state.status.NodeID, Exportable: state.exportable}
		if state.section != nil {
			redacted := state.section.Redacted()
			view.Security = &redacted
			// A partial or unknown snapshot only lists the addresses it could
			// see, so a number would read as "exactly this many". Null says
			// the truth: the count is not known.
			if state.section.AllComplete() {
				count := state.section.UniqueBanCount()
				view.UniqueBanned = &count
			}
		}
		views = append(views, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"now":   now,
		"nodes": views,
	})
}

// handleBans writes one address per line. With ?node= it exports that node;
// without it exports the union of the nodes explicitly enabled in the server
// configuration. A complete but empty list is a valid, successful export.
func (s *Server) handleBans(w http.ResponseWriter, r *http.Request, _ *auth.Session) {
	now := s.cfg.Now().UTC()
	ctx := r.Context()

	if len(s.cfg.securityEnabled) == 0 {
		writeError(w, http.StatusConflict, "security export is not configured")
		return
	}

	values := r.URL.Query()["node"]
	if len(values) > 1 {
		writeError(w, http.StatusBadRequest, "node must be specified at most once")
		return
	}
	nodeID := ""
	if len(values) == 1 {
		nodeID = values[0]
		if nodeID == "" {
			// An empty value is a caller bug, not a request for every node.
			writeError(w, http.StatusBadRequest, "node must not be empty")
			return
		}
	}
	if nodeID != "" {
		known, err := s.cfg.Store.KnownNodes(ctx)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "storage unavailable")
			return
		}
		if !containsNode(known, nodeID) {
			writeError(w, http.StatusNotFound, "unknown node")
			return
		}
		addresses, blocked := s.banList(ctx, nodeID, now)
		if blocked != nil {
			writeError(w, blocked.status, blocked.reason)
			return
		}
		writeBans(w, addresses, 1)
		return
	}

	// A merged export must not silently skip a node: a firewall document that
	// omits one host reads as "clean" for that host, which is the one mistake
	// this endpoint must never make.
	enabled := s.enabledNodes()
	merged := make([]string, 0, 16)
	for _, id := range enabled {
		addresses, blocked := s.banList(ctx, id, now)
		if blocked != nil {
			writeError(w, blocked.status, fmt.Sprintf("%s: %s", id, blocked.reason))
			return
		}
		merged = append(merged, addresses...)
	}
	writeBans(w, sortedUnique(merged), len(enabled))
}

// banList returns the sorted addresses for one node, or the refusal that
// stops the export.
func (s *Server) banList(ctx context.Context, nodeID string, now time.Time) ([]string, *refusal) {
	if !s.cfg.securityEnabled[nodeID] {
		return nil, refuse(http.StatusConflict, "security export is not enabled for this node")
	}
	status, err := s.cfg.Store.NodeStatus(ctx, nodeID)
	if errors.Is(err, storage.ErrUnknownNode) {
		// A credential-less node has no heartbeat, so it cannot be fresh.
		return nil, refuse(http.StatusConflict, "host telemetry is not fresh")
	}
	if err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "storage unavailable")
	}
	if status.State != storage.StateFresh {
		// A host that stopped reporting may have stopped banning too. Its last
		// list is evidence about the past, not a firewall state now.
		return nil, refuse(http.StatusConflict, "host telemetry is not fresh")
	}
	snapshot, found, err := s.cfg.Store.SecurityLatest(ctx, nodeID)
	if err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "storage unavailable")
	}
	if !found {
		return nil, refuse(http.StatusConflict, "no security snapshot has been received")
	}
	if reason := snapshotExpired(snapshot.ObservedAt, now); reason != "" {
		return nil, refuse(http.StatusConflict, "%s", reason)
	}
	section, err := snapshot.Section()
	if err != nil {
		return nil, refuse(http.StatusServiceUnavailable, "stored security snapshot is unreadable")
	}
	if !section.AllComplete() {
		return nil, refuse(http.StatusConflict, "security coverage is incomplete")
	}
	return section.SortedAddresses(), nil
}

func snapshotExpired(observed, now time.Time) string {
	if now.Sub(observed) > SecuritySnapshotMaxAge {
		return "security snapshot is older than 15 minutes"
	}
	if observed.Sub(now) > SecurityFutureTolerance {
		return "security snapshot is dated in the future"
	}
	return ""
}

// securityStates builds the fleet view from two queries, never one per node.
func (s *Server) securityStates(ctx context.Context, now time.Time) ([]securityState, error) {
	statuses, err := s.cfg.Store.NodeStatuses(ctx)
	if err != nil {
		return nil, err
	}
	snapshots, err := s.securitySnapshots(ctx)
	if err != nil {
		return nil, err
	}
	byNode := make(map[string]storage.SecuritySnapshot, len(snapshots))
	for _, snapshot := range snapshots {
		byNode[snapshot.NodeID] = snapshot
	}

	states := make([]securityState, 0, len(statuses)+len(snapshots))
	seen := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		seen[status.NodeID] = true
		states = append(states, s.securityStateOf(status, byNode[status.NodeID], now))
	}
	// A snapshot without a credential or sample is still worth showing.
	extra := make([]string, 0, len(snapshots))
	for _, snapshot := range snapshots {
		if !seen[snapshot.NodeID] {
			extra = append(extra, snapshot.NodeID)
		}
	}
	sort.Strings(extra)
	for _, nodeID := range extra {
		states = append(states, s.securityStateOf(storage.NodeStatus{NodeID: nodeID, State: storage.StateNever}, byNode[nodeID], now))
	}
	sort.Slice(states, func(i, j int) bool { return states[i].status.NodeID < states[j].status.NodeID })
	return states, nil
}

func (s *Server) securityStateOf(status storage.NodeStatus, snapshot storage.SecuritySnapshot, now time.Time) securityState {
	state := securityState{status: status}
	if snapshot.NodeID == "" {
		return state
	}
	state.snapshot = &snapshot
	section, err := snapshot.Section()
	if err != nil {
		state.blocked = refuse(http.StatusServiceUnavailable, "stored security snapshot is unreadable")
		return state
	}
	state.section = section
	expired := snapshotExpired(snapshot.ObservedAt, now)
	switch {
	case !s.cfg.securityEnabled[status.NodeID]:
		state.blocked = refuse(http.StatusConflict, "security export is not enabled for this node")
	case status.State != storage.StateFresh:
		state.blocked = refuse(http.StatusConflict, "host telemetry is not fresh")
	case expired != "":
		state.blocked = refuse(http.StatusConflict, "%s", expired)
	case !section.AllComplete():
		state.blocked = refuse(http.StatusConflict, "security coverage is incomplete")
	default:
		state.exportable = true
	}
	return state
}

func (s *Server) securitySnapshots(ctx context.Context) ([]storage.SecuritySnapshot, error) {
	return s.cfg.Store.SecurityLatestAll(ctx)
}

func (s *Server) enabledNodes() []string {
	out := make([]string, 0, len(s.cfg.securityEnabled))
	for nodeID := range s.cfg.securityEnabled {
		out = append(out, nodeID)
	}
	sort.Strings(out)
	return out
}

func writeBans(w http.ResponseWriter, addresses []string, hosts int) {
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	// The covered host count is part of the answer: an empty file from one
	// host and an empty file from twelve are very different facts.
	header.Set("X-Helios-Covered-Nodes", strconv.Itoa(hosts))
	header.Set("X-Helios-Ban-Count", strconv.Itoa(len(addresses)))
	w.WriteHeader(http.StatusOK)
	for _, address := range addresses {
		_, _ = w.Write([]byte(address + "\n"))
	}
}

func containsNode(nodes []string, nodeID string) bool {
	for _, candidate := range nodes {
		if candidate == nodeID {
			return true
		}
	}
	return false
}

// sortedUnique dedupes by canonical text and orders IPv4 before IPv6.
func sortedUnique(addresses []string) []string {
	section := protocol.PatrolSecurity{Sources: []protocol.SecuritySource{{Name: "ufw-config", IPs: addresses}}}
	return section.SortedAddresses()
}
