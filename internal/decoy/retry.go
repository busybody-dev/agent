package decoy

import (
	"context"
	"time"
)

const (
	firstDelay = 5 * time.Millisecond
	maxDelay   = time.Second
)

// Retry spaces out attempts after a failure that should pass, such as the machine running out of
// resources. It keeps the decoy alive without using up the CPU. The zero value is ready to use.
type Retry struct {
	delay time.Duration
}

// Wait pauses before the next attempt, or until ctx is done. Each pause is longer than the last, up to a
// second.
func (r *Retry) Wait(ctx context.Context) {
	r.delay = min(max(2*r.delay, firstDelay), maxDelay)
	select {
	case <-ctx.Done():
	case <-time.After(r.delay):
	}
}

// Reset makes the next pause short again. Call it after a success.
func (r *Retry) Reset() { r.delay = 0 }
