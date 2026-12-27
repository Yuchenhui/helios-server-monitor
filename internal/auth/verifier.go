package auth

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// ReplayWindow bounds how far a request timestamp may differ from server time.
const ReplayWindow = 300 * time.Second

// NonceCapacity bounds the replay cache. Full means reject, not evict.
const NonceCapacity = 4096

// Status is the HTTP status the receiver must answer with. The mapping is part
// of the protocol contract and is asserted by the vector tests.
type Status int

const (
	StatusAccepted     Status = 204
	StatusMalformed    Status = 400
	StatusUnauthorized Status = 401
	StatusReplayed     Status = 409
	StatusTooLarge     Status = 413
	StatusRateLimited  Status = 429
	StatusUnavailable  Status = 503
)

// Request is the authenticated envelope a server receives.
type Request struct {
	NodeID    string
	Timestamp string
	Nonce     string
	Signature string
	Body      []byte
}

// Verifier authenticates one report request. It never trusts a decoded body
// before the raw bytes have been signed off.
type Verifier struct {
	Keys   KeyStore
	Nonces *NonceStore
	Window time.Duration
	Now    func() time.Time
}

// NewVerifier builds a verifier with the default window, bounded nonce cache
// and the system clock.
func NewVerifier(keys KeyStore) *Verifier {
	return &Verifier{
		Keys:   keys,
		Nonces: NewNonceStore(ReplayWindow, NonceCapacity),
		Window: ReplayWindow,
		Now:    time.Now,
	}
}

// Authenticated is the verified envelope of one report request.
type Authenticated struct {
	Report      *protocol.Report
	Nonce       string
	RequestTime time.Time
}

// Authenticate verifies size, headers, clock, signature and body shape without
// consuming the nonce. Callers that persist replays atomically (the server)
// use this and record the nonce in the same transaction as the sample.
func (v *Verifier) Authenticate(ctx context.Context, req Request) (Status, Authenticated, error) {
	if len(req.Body) > protocol.MaxBodyBytes {
		return StatusTooLarge, Authenticated{}, errors.New("auth: body too large")
	}
	if req.NodeID == "" || req.Timestamp == "" || req.Nonce == "" || req.Signature == "" {
		return StatusMalformed, Authenticated{}, errors.New("auth: missing envelope header")
	}
	requestTime, err := parseTimestamp(req.Timestamp)
	if err != nil {
		return StatusMalformed, Authenticated{}, err
	}
	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	window := v.Window
	if window <= 0 {
		window = ReplayWindow
	}
	skew := now.Sub(requestTime)
	if skew < -window || skew > window {
		return StatusUnauthorized, Authenticated{}, errors.New("auth: timestamp outside replay window")
	}
	key, err := v.Keys.NodeKey(ctx, req.NodeID)
	if err != nil {
		if errors.Is(err, ErrUnknownNode) {
			return StatusUnauthorized, Authenticated{}, err
		}
		return StatusUnavailable, Authenticated{}, err
	}
	if err := protocol.Verify(key, req.Signature, req.Timestamp, req.Nonce, req.NodeID, req.Body); err != nil {
		return StatusUnauthorized, Authenticated{}, err
	}
	report, err := protocol.Parse(req.Body)
	if err != nil {
		return StatusMalformed, Authenticated{}, err
	}
	if report.NodeID != req.NodeID {
		return StatusUnauthorized, Authenticated{}, errors.New("auth: body node does not match envelope")
	}
	return StatusAccepted, Authenticated{Report: report, Nonce: req.Nonce, RequestTime: requestTime}, nil
}

// Verify authenticates and records the nonce in the in-memory cache. It is the
// stateless path used by tests and by deployments without a database.
func (v *Verifier) Verify(ctx context.Context, req Request) (Status, *protocol.Report, error) {
	status, authed, err := v.Authenticate(ctx, req)
	if status != StatusAccepted {
		return status, nil, err
	}
	if v.Nonces != nil {
		if nerr := v.Nonces.Accept(req.NodeID, req.Nonce, authed.RequestTime); nerr != nil {
			switch {
			case errors.Is(nerr, ErrReplayNonce):
				return StatusReplayed, nil, nerr
			case errors.Is(nerr, ErrNonceCapacity):
				return StatusRateLimited, nil, nerr
			default:
				return StatusUnavailable, nil, nerr
			}
		}
	}
	return StatusAccepted, authed.Report, nil
}

func parseTimestamp(ts string) (time.Time, error) {
	if len(ts) < 10 || len(ts) > 12 {
		return time.Time{}, errors.New("auth: invalid timestamp")
	}
	for _, c := range []byte(ts) {
		if c < '0' || c > '9' {
			return time.Time{}, errors.New("auth: invalid timestamp")
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return time.Time{}, errors.New("auth: invalid timestamp")
	}
	return time.Unix(sec, 0).UTC(), nil
}
