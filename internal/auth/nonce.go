package auth

import (
	"errors"
	"sync"
	"time"
)

// ErrReplayNonce means this node already delivered this nonce.
var ErrReplayNonce = errors.New("auth: replayed nonce")

// ErrNonceCapacity means the replay cache is full. Requests are rejected
// rather than evicting live nonces, so a flood cannot erase replay history.
var ErrNonceCapacity = errors.New("auth: nonce capacity exhausted")

// NonceStore remembers accepted nonces per node until their request falls
// outside the clock window.
type NonceStore struct {
	mu       sync.Mutex
	window   time.Duration
	capacity int
	entries  map[string]map[string]time.Time
	count    int
}

// NewNonceStore builds a store that retains a nonce for window and holds at
// most capacity entries in total.
func NewNonceStore(window time.Duration, capacity int) *NonceStore {
	if window <= 0 {
		window = 5 * time.Minute
	}
	if capacity <= 0 {
		capacity = 4096
	}
	return &NonceStore{
		window:   window,
		capacity: capacity,
		entries:  make(map[string]map[string]time.Time),
	}
}

// Accept records nonce for nodeID at request time. It returns ErrReplayNonce
// if seen before and ErrNonceCapacity when the cache is full.
func (s *NonceStore) Accept(nodeID, nonce string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.purge(at)

	node := s.entries[nodeID]
	if node != nil {
		if _, seen := node[nonce]; seen {
			return ErrReplayNonce
		}
	}
	if s.count >= s.capacity {
		return ErrNonceCapacity
	}
	if node == nil {
		node = make(map[string]time.Time)
		s.entries[nodeID] = node
	}
	node[nonce] = at.Add(s.window)
	s.count++
	return nil
}

// purge drops entries whose acceptance window has passed.
func (s *NonceStore) purge(now time.Time) {
	for nodeID, node := range s.entries {
		for nonce, expires := range node {
			if now.After(expires) {
				delete(node, nonce)
				s.count--
			}
		}
		if len(node) == 0 {
			delete(s.entries, nodeID)
		}
	}
}

// Len reports the number of retained nonces. Intended for tests and metrics.
func (s *NonceStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}
