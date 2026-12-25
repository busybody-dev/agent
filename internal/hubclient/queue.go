package hubclient

import "sync"

const (
	// maxQueue is how much memory the waiting hits can use.
	maxQueue = 32 << 20
	// itemOverhead is roughly what a waiting hit uses on top of its data.
	itemOverhead = 128
)

// item is a hit, ready to send.
type item struct {
	id   string
	data []byte
}

func (i item) size() int { return len(i.data) + itemOverhead }

// queue holds the hits that wait to be sent, oldest first. When it's full, the oldest are dropped. It's safe
// to use from several goroutines at once.
type queue struct {
	// wake gets a value when there may be something to send.
	wake chan struct{}

	mu      sync.Mutex
	items   []item
	size    int
	dropped int
	// full is true from the first hit that had to be dropped until the queue is empty again.
	full bool
}

func newQueue() *queue { return &queue{wake: make(chan struct{}, 1)} }

// add puts a hit at the end. It never blocks. It returns true if the queue just became full.
func (q *queue) add(i item) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, i)
	q.size += i.size()
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return q.trim()
}

// putBack returns hits that couldn't be sent to the front, in the same order.
func (q *queue) putBack(items []item) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(items[:len(items):len(items)], q.items...)
	for _, i := range items {
		q.size += i.size()
	}
	return q.trim()
}

// trim drops the oldest hits until the rest fit. The caller holds the lock.
func (q *queue) trim() bool {
	wasFull := q.full
	for q.size > maxQueue {
		q.pop()
		q.dropped++
		q.full = true
	}
	return q.full && !wasFull
}

// pop removes the oldest hit. The caller holds the lock.
func (q *queue) pop() item {
	i := q.items[0]
	q.items[0] = item{} // Otherwise its data stays in memory.
	q.items = q.items[1:]
	q.size -= i.size()
	return i
}

// take removes the oldest hits, as many as fit in one request. It returns none if the queue is empty.
func (q *queue) take() []item {
	q.mu.Lock()
	defer q.mu.Unlock()
	var batch []item
	body := len("[]")
	for len(q.items) > 0 {
		body += len(q.items[0].data) + len(",")
		// A hit that's too big by itself is sent anyway. The hub then says what's wrong with it.
		if len(batch) > 0 && body > maxBody {
			return batch
		}
		batch = append(batch, q.pop())
	}
	q.full = false
	return batch
}

// drop counts hits that are lost for another reason than a full queue.
func (q *queue) drop(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dropped += n
}

// counts returns how many hits are waiting, and how many were dropped since the start.
func (q *queue) counts() (waiting, dropped int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items), q.dropped
}
