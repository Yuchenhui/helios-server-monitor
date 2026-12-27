package auth

import (
	"context"
	"errors"
	"sync"
)

// KeySize is the node key length in bytes.
const KeySize = 32

// ErrUnknownNode means no key is registered for the node ID.
var ErrUnknownNode = errors.New("auth: unknown node")

// KeyStore resolves node credentials. Implementations must never log or
// return key material through any API response.
type KeyStore interface {
	NodeKey(ctx context.Context, nodeID string) ([]byte, error)
}

// MemoryKeys is an in-memory registry used by tests and by the server before
// durable storage is wired in.
type MemoryKeys struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

// NewMemoryKeys returns an empty registry.
func NewMemoryKeys() *MemoryKeys {
	return &MemoryKeys{keys: make(map[string][]byte)}
}

// Set registers or replaces the key for nodeID.
func (m *MemoryKeys) Set(nodeID string, key []byte) error {
	if len(key) != KeySize {
		return errors.New("auth: node key must be 32 bytes")
	}
	clone := make([]byte, KeySize)
	copy(clone, key)
	m.mu.Lock()
	m.keys[nodeID] = clone
	m.mu.Unlock()
	return nil
}

// Revoke removes the node entirely; later reports fail authentication.
func (m *MemoryKeys) Revoke(nodeID string) {
	m.mu.Lock()
	delete(m.keys, nodeID)
	m.mu.Unlock()
}

// NodeKey implements KeyStore.
func (m *MemoryKeys) NodeKey(_ context.Context, nodeID string) ([]byte, error) {
	m.mu.RLock()
	key, ok := m.keys[nodeID]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrUnknownNode
	}
	clone := make([]byte, len(key))
	copy(clone, key)
	return clone, nil
}
