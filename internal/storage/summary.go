package storage

// PatrolSummary is the read-only, machine-readable answer to one local
// question: "what do we currently know about these nodes?" It is printed by
// `helios-server -patrol-summary` over an authorised SSH session and never
// contains addresses, assets or key material.

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// SummaryNode is one node's integrated state.
type SummaryNode struct {
	NodeID       string     `json:"node_id"`
	State        string     `json:"state"`
	Stale        bool       `json:"stale"`
	LastObserved *time.Time `json:"last_observed"`
	LastReceived *time.Time `json:"last_received"`
	ObservedAge  int64      `json:"observed_age_secs"`
	ReceivedAge  int64      `json:"received_age_secs"`
	// Latest is the newest host sample's key values. It carries no address
	// and no inventory: the summary is for a quick human check, not a dump.
	Latest       *LatestValues              `json:"latest"`
	Fast         json.RawMessage            `json:"fast"`
	Daily        json.RawMessage            `json:"daily"`
	Security     *protocol.RedactedSecurity `json:"security"`
	UniqueBanned *int                       `json:"unique_banned"`
}

// Summary is the whole document.
type Summary struct {
	Now   time.Time     `json:"now"`
	Nodes []SummaryNode `json:"nodes"`
}

// PatrolSummary builds the document from whatever tables exist. A database
// written by an older build simply has no security table and reports nulls;
// it is never migrated by this path.
func (s *Store) PatrolSummary(ctx context.Context) (*Summary, error) {
	now := s.now().UTC()
	statuses, err := s.NodeStatuses(ctx)
	if err != nil {
		return nil, err
	}
	patrols, err := s.patrolRows(ctx)
	if err != nil {
		return nil, err
	}
	securities, err := s.securityRows(ctx)
	if err != nil {
		return nil, err
	}
	overviews, err := s.Overviews(ctx)
	if err != nil {
		return nil, err
	}

	out := &Summary{Now: now, Nodes: make([]SummaryNode, 0, len(statuses))}
	index := make(map[string]int, len(statuses))
	add := func(nodeID string) *SummaryNode {
		if position, ok := index[nodeID]; ok {
			return &out.Nodes[position]
		}
		index[nodeID] = len(out.Nodes)
		out.Nodes = append(out.Nodes, SummaryNode{NodeID: nodeID, State: StateNever})
		return &out.Nodes[len(out.Nodes)-1]
	}

	latest := make(map[string]*LatestValues, len(overviews))
	for _, overview := range overviews {
		latest[overview.NodeID] = overview.Latest
	}
	for _, status := range statuses {
		node := add(status.NodeID)
		node.State = status.State
		node.Stale = status.Stale
		node.Latest = latest[status.NodeID]
		node.ObservedAge = status.ObservedAge
		node.ReceivedAge = status.ReceivedAge
		if !status.LastObserved.IsZero() {
			observed := status.LastObserved
			node.LastObserved = &observed
		}
		if !status.LastReceived.IsZero() {
			received := status.LastReceived
			node.LastReceived = &received
		}
	}
	for _, section := range patrols {
		node := add(section.NodeID)
		node.Fast = section.Fast
		node.Daily = section.Daily
	}
	for _, snapshot := range securities {
		node := add(snapshot.NodeID)
		section, err := snapshot.Section()
		if err != nil {
			return nil, err
		}
		redacted := section.Redacted()
		node.Security = &redacted
		// Same rule as the API: a number only when the snapshot is complete.
		if section.AllComplete() {
			count := section.UniqueBanCount()
			node.UniqueBanned = &count
		}
	}
	return out, nil
}

func (s *Store) patrolRows(ctx context.Context) ([]PatrolSnapshot, error) {
	ok, err := s.hasTable(ctx, "patrol_latest")
	if err != nil || !ok {
		return nil, err
	}
	return s.PatrolLatest(ctx)
}

func (s *Store) securityRows(ctx context.Context) ([]SecuritySnapshot, error) {
	ok, err := s.hasTable(ctx, "security_latest")
	if err != nil || !ok {
		return nil, err
	}
	return s.SecurityLatestAll(ctx)
}
