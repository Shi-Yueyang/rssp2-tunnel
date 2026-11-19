// Package appnet owns the local application side of a tunnel: the TCP
// listener or UDP socket, the acceptance policy for a second app
// connection, the bounded send queue and delivery to the application. It
// has no knowledge of RSSP-2.
package appnet

import (
	"errors"
	"sync/atomic"
)

// ErrNoApp is returned by Write when no application is connected.
var ErrNoApp = errors.New("no app connection")

// Queue is the bounded FIFO between the app reader and the DT scheduler.
// Push blocks while the queue is full, which stops the reader and propagates
// backpressure through local TCP to the app's write(). Entries are never
// dropped by the sender, and the queue outlives network reconnects; it is
// emptied explicitly with Discard when an app terminates in app-driven mode.
type Queue struct {
	ch       chan []byte
	maxChunk int
	depth    atomic.Int64 // bytes queued, for the status page
}

// NewQueue creates a queue holding at most capacityBytes of application
// data, split into chunks of maxChunk bytes at most.
func NewQueue(capacityBytes, maxChunk int) *Queue {
	if maxChunk <= 0 {
		maxChunk = 1348
	}
	if capacityBytes < maxChunk {
		capacityBytes = maxChunk
	}
	chunks := capacityBytes / maxChunk
	if chunks < 1 {
		chunks = 1
	}
	return &Queue{ch: make(chan []byte, chunks), maxChunk: maxChunk}
}

// MaxChunk is the largest chunk the queue accepts; readers use it as their
// read buffer size so one read never needs slicing.
func (q *Queue) MaxChunk() int { return q.maxChunk }

// Push enqueues a copy of b, blocking while the queue is full. It returns
// false if done is closed first (the app connection was replaced or the
// tunnel is stopping), in which case b is not enqueued.
func (q *Queue) Push(b []byte, done <-chan struct{}) bool {
	select {
	case <-done:
		return false
	default:
	}
	chunk := append([]byte(nil), b...)
	select {
	case q.ch <- chunk:
		q.depth.Add(int64(len(chunk)))
		return true
	case <-done:
		return false
	}
}

// PushDropOldest enqueues a copy of b, evicting queued chunks from the head
// until there is room. It returns the number of evicted bytes (0 when the
// queue had space) and never blocks. Transports without backpressure (UDP)
// use it: the application's stream cannot be paused, so freshness wins over
// completeness and the tunnel keeps a visible count of what was lost.
func (q *Queue) PushDropOldest(b []byte) int64 {
	chunk := append([]byte(nil), b...)
	var dropped int64
	for {
		select {
		case q.ch <- chunk:
			q.depth.Add(int64(len(chunk)))
			return dropped
		default:
		}
		old, ok := q.TryPop()
		if !ok {
			continue // a concurrent reader freed space; retry the push
		}
		dropped += int64(len(old))
	}
}

// TryPop removes the oldest chunk without blocking.
func (q *Queue) TryPop() ([]byte, bool) {
	select {
	case chunk := <-q.ch:
		q.depth.Add(-int64(len(chunk)))
		return chunk, true
	default:
		return nil, false
	}
}

// Discard empties the queue and returns how many bytes were dropped. The
// app-driven lifecycle uses it when the local app terminates, so unsent bytes
// from that app are not delivered during the next app's session.
func (q *Queue) Discard() int64 {
	var dropped int64
	for {
		select {
		case chunk := <-q.ch:
			dropped += int64(len(chunk))
			q.depth.Add(-int64(len(chunk)))
		default:
			return dropped
		}
	}
}

// Depth reports how many bytes are queued.
func (q *Queue) Depth() int64 { return q.depth.Load() }
