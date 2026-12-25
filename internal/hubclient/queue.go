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
	// blamed is true once the log says that the hub can't handle this hit.
	blamed bool
}

func (i item) size() int { return len(i.data) + itemOverhead }

// queue holds the hits that wait to be sent, oldest first. Those that the hub couldn't handle are set aside, so
// that they don't hold up the others. When it's full, the ones set aside are dropped first, and then the oldest.
// It's safe to use from several goroutines at once.
type queue struct {
	// wake gets a value when there may be something to send.
	wake chan struct{}

	mu      sync.Mutex
	items   []item
	aside   []item
	size    int // Of both.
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

// setAside keeps hits apart from the others, behind those already there. Like add, it returns true if the queue
// just became full.
func (q *queue) setAside(items []item) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.aside = append(q.aside, items...)
	for _, i := range items {
		q.size += i.size()
	}
	return q.trim()
}

// trim drops hits until the rest fit. The caller holds the lock.
func (q *queue) trim() bool {
	wasFull := q.full
	for q.size > maxQueue {
		if len(q.aside) > 0 {
			q.pop(&q.aside)
		} else {
			q.pop(&q.items)
		}
		q.dropped++
		q.full = true
	}
	return q.full && !wasFull
}

// pop removes the oldest hit of a list. The caller holds the lock.
func (q *queue) pop(from *[]item) item {
	i := (*from)[0]
	(*from)[0] = item{} // Otherwise its data stays in memory.
	*from = (*from)[1:]
	q.size -= i.size()
	return i
}

// take removes the oldest hits, as many as fit in one request and at most limit. It returns none if there are none,
// other than those set aside.
func (q *queue) take(limit int) []item {
	q.mu.Lock()
	defer q.mu.Unlock()
	var batch []item
	body := len("[]")
	for len(q.items) > 0 {
		body += len(q.items[0].data) + len(",")
		// A hit that's too big by itself is sent anyway. The hub then says what's wrong with it.
		if len(batch) == limit || len(batch) > 0 && body > maxBody {
			return batch
		}
		batch = append(batch, q.pop(&q.items))
	}
	q.full = false
	return batch
}

// takeAside removes the hit that was set aside first. It returns none if there are none.
func (q *queue) takeAside() []item {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.aside) == 0 {
		return nil
	}
	return []item{q.pop(&q.aside)}
}

// hasAside returns whether any hits are set aside.
func (q *queue) hasAside() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.aside) > 0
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
	return len(q.items) + len(q.aside), q.dropped
}
