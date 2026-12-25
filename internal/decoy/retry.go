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
// resources. It keeps the decoy alive without using up the CPU.
type Retry struct {
	// Trouble gets the reason when attempts have failed for more than a second, and nil when one works again.
	Trouble func(error)

	delay   time.Duration
	trouble bool
}

// Wait pauses before the next attempt, or until ctx is done. Each pause is longer than the last, up to a
// second. err is why the last attempt failed.
func (r *Retry) Wait(ctx context.Context, err error) {
	r.delay = min(max(2*r.delay, firstDelay), maxDelay)
	if r.delay == maxDelay && !r.trouble {
		r.trouble = true
		r.Trouble(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(r.delay):
	}
}

// Reset makes the next pause short again. Call it after a success.
func (r *Retry) Reset() {
	r.delay = 0
	if r.trouble {
		r.trouble = false
		r.Trouble(nil)
	}
}
