package health

import (
	"context"
	"slices"
	"sync"
	"time"
)

const (
	// interval is the time between two looks at the parts of the agent.
	interval = 10 * time.Second
	// spare is how many more looks a part gets after it should have been heard from.
	spare = 6
)

// Monitor notices when a part of the agent is stuck. It's safe to use from several goroutines at once.
//
// It counts its own looks instead of reading a clock. When a container is paused, the clock goes on but nothing
// can run, and the agent must not think it's stuck when it continues.
type Monitor struct {
	interval time.Duration

	mu sync.Mutex
	// left is how many more looks each part has before it counts as stuck.
	left  map[string]int
	stuck string
}

// NewMonitor returns a monitor that watches nothing yet.
func NewMonitor() *Monitor { return NewMonitorEvery(interval) }

// NewMonitorEvery returns a monitor that looks at the parts this often. It's for tests that can't wait.
func NewMonitorEvery(interval time.Duration) *Monitor {
	return &Monitor{interval: interval, left: map[string]int{}}
}

// Promise says that a part of the agent works, and will call Promise again within the given time. If it
// doesn't, it's stuck.
func (m *Monitor) Promise(part string, within time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.left[part] = int(within/m.interval) + 1 + spare
}

// Watch waits until a part of the agent is stuck, and returns its name. It returns nothing when ctx is done.
func (m *Monitor) Watch(ctx context.Context) string {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-ticker.C:
			if part := m.look(); part != "" {
				return part
			}
		}
	}
}

func (m *Monitor) look() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var stuck []string
	for part := range m.left {
		m.left[part]--
		if m.left[part] <= 0 {
			stuck = append(stuck, part)
		}
	}
	if len(stuck) > 0 {
		m.stuck = slices.Min(stuck)
	}
	return m.stuck
}

// answer is what the healthcheck command gets to see.
func (m *Monitor) answer() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stuck != "" {
		return "the agent is stuck: " + m.stuck
	}
	return healthy
}
