package main

import (
	"sync"
	"time"
)

// Item is one built report waiting for delivery. The body is signed again on
// every attempt, so the sample ID and observation time survive retries while
// the timestamp and nonce stay fresh.
type Item struct {
	SampleID   string
	ObservedAt time.Time
	Body       []byte
	QueuedAt   time.Time
}

// Queue is a bounded, in-memory retry queue. It is deliberately not durable:
// a restart may lose buffered samples, which is preferable to an unbounded
// disk spool the agent cannot manage.
type Queue struct {
	mu       sync.Mutex
	items    []Item
	bytes    int
	maxBytes int
	maxAge   time.Duration
	evicted  int
}

// NewQueue builds a queue bounded by total body bytes and item age.
func NewQueue(maxBytes int, maxAge time.Duration) *Queue {
	return &Queue{maxBytes: maxBytes, maxAge: maxAge}
}

// Push appends an item, dropping the oldest entries when the byte budget would
// be exceeded. It returns the number of evicted items.
func (q *Queue) Push(item Item) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	dropped := 0
	if len(item.Body) > q.maxBytes {
		q.evicted++
		return 1
	}
	for q.bytes+len(item.Body) > q.maxBytes && len(q.items) > 0 {
		q.dropOldest()
		q.evicted++
		dropped++
	}
	q.items = append(q.items, item)
	q.bytes += len(item.Body)
	return dropped
}

// Front returns the oldest item without removing it.
func (q *Queue) Front() (Item, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return Item{}, false
	}
	return q.items[0], true
}

// DropFront removes the oldest item after it was delivered or rejected.
func (q *Queue) DropFront() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dropOldest()
}

// Prune removes items older than the configured age and returns how many went.
func (q *Queue) Prune(now time.Time) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	dropped := 0
	for len(q.items) > 0 && now.Sub(q.items[0].QueuedAt) > q.maxAge {
		q.dropOldest()
		q.evicted++
		dropped++
	}
	return dropped
}

// Len reports the queued item count.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Bytes reports the queued body bytes.
func (q *Queue) Bytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.bytes
}

// Evicted reports how many items were dropped before delivery.
func (q *Queue) Evicted() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.evicted
}

func (q *Queue) dropOldest() {
	if len(q.items) == 0 {
		return
	}
	q.bytes -= len(q.items[0].Body)
	q.items = q.items[1:]
}
