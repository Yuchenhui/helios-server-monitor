package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// Outcome is how one delivery attempt ended.
type Outcome int

const (
	// OutcomeAccepted means the server stored the sample.
	OutcomeAccepted Outcome = iota
	// OutcomeDuplicate means the server already stored this sample ID.
	OutcomeDuplicate
	// OutcomeRetry means the attempt should be repeated later.
	OutcomeRetry
	// OutcomeRejected means the request will never be accepted; drop it.
	OutcomeRejected
)

func (o Outcome) String() string {
	switch o {
	case OutcomeAccepted:
		return "accepted"
	case OutcomeDuplicate:
		return "duplicate"
	case OutcomeRetry:
		return "retry"
	default:
		return "rejected"
	}
}

// Sender posts signed reports to the fixed endpoint. It never reads a response
// body as instructions and never follows redirects.
type Sender struct {
	client  *http.Client
	url     string
	nodeID  string
	key     []byte
	now     func() time.Time
	nonceFn func() (string, error)
}

// NewSender builds a sender with certificate verification, no redirects and
// bounded timeouts.
func NewSender(reportURL, nodeID string, key []byte, tlsConfig *tls.Config) *Sender {
	return NewSenderWithClient(newHTTPClient(tlsConfig), reportURL, nodeID, key)
}

// NewSenderWithClient lets tests supply a client pinned to a test CA.
func NewSenderWithClient(client *http.Client, reportURL, nodeID string, key []byte) *Sender {
	return &Sender{
		client:  client,
		url:     reportURL,
		nodeID:  nodeID,
		key:     key,
		now:     time.Now,
		nonceFn: NewNonce,
	}
}

// newHTTPClient builds the production client: TLS verification against the
// system or pinned CA, one idle connection, no redirects.
func newHTTPClient(tlsConfig *tls.Config) *http.Client {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     tlsConfig,
			MaxIdleConnsPerHost: 1,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Send performs one attempt. The signature covers the raw body and a fresh
// timestamp/nonce pair, so retries cannot be replayed.
func (s *Sender) Send(ctx context.Context, body []byte) (Outcome, int, error) {
	timestamp := fmt.Sprintf("%d", s.now().UTC().Unix())
	nonce, err := s.nonceFn()
	if err != nil {
		return OutcomeRetry, 0, err
	}
	signature := protocol.Sign(s.key, timestamp, nonce, s.nodeID, body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return OutcomeRejected, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(protocol.HeaderNode, s.nodeID)
	req.Header.Set(protocol.HeaderTimestamp, timestamp)
	req.Header.Set(protocol.HeaderNonce, nonce)
	req.Header.Set(protocol.HeaderSignature, signature)

	resp, err := s.client.Do(req)
	if err != nil {
		return OutcomeRetry, 0, err
	}
	defer resp.Body.Close()
	// Drain a bounded prefix so the connection can be reused, and ignore it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode == http.StatusNoContent:
		return OutcomeAccepted, resp.StatusCode, nil
	case resp.StatusCode == http.StatusConflict:
		return OutcomeDuplicate, resp.StatusCode, nil
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
		return OutcomeRetry, resp.StatusCode, nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return OutcomeRejected, resp.StatusCode, errors.New("agent: unexpected redirect")
	default:
		return OutcomeRejected, resp.StatusCode, nil
	}
}
