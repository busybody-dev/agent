package decoy

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r Retry
		pause := func(ctx context.Context) time.Duration {
			begin := time.Now()
			r.Wait(ctx)
			return time.Since(begin)
		}

		var got []time.Duration
		for range 11 {
			got = append(got, pause(t.Context())/time.Millisecond)
		}
		if want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000}; !slices.Equal(got, want) {
			t.Errorf("paused for %d ms, want %d", got, want)
		}

		stopped, cancel := context.WithCancel(t.Context())
		cancel()
		if got := pause(stopped); got != 0 {
			t.Errorf("paused for %v after stopping, want no pause", got)
		}

		r.Reset()
		if got := pause(t.Context()); got != firstDelay {
			t.Errorf("paused for %v after a success, want %v", got, firstDelay)
		}
	})
}
