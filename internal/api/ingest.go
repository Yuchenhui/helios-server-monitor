package api

import (
	"errors"
	"github.com/Yuchenhui/helios-server-monitor/internal/auth"
	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
	"github.com/Yuchenhui/helios-server-monitor/internal/storage"
	"io"
	"net/http"
)

// handleReport accepts one signed sample. Success is 204 with no body; the
// nonce and the sample commit atomically inside storage.Ingest.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}
		w.WriteHeader(status)
		return
	}
	req := auth.Request{
		NodeID:    r.Header.Get(protocol.HeaderNode),
		Timestamp: r.Header.Get(protocol.HeaderTimestamp),
		Nonce:     r.Header.Get(protocol.HeaderNonce),
		Signature: r.Header.Get(protocol.HeaderSignature),
		Body:      body,
	}
	status, authed, err := s.cfg.Verifier.Authenticate(r.Context(), req)
	if status != auth.StatusAccepted {
		w.WriteHeader(int(status))
		return
	}
	receivedAt := s.cfg.Now().UTC()
	window := s.cfg.Verifier.Window
	if window <= 0 {
		window = auth.ReplayWindow
	}
	result, err := s.cfg.Store.Ingest(r.Context(), req.NodeID, authed.Nonce,
		authed.RequestTime.Add(window), receivedAt, authed.Report)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch result {
	case storage.IngestReplay:
		w.WriteHeader(http.StatusConflict)
	case storage.IngestAccepted:
		s.PublishReport(req.NodeID, receivedAt)
		w.WriteHeader(http.StatusNoContent)
	case storage.IngestDuplicate:
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
