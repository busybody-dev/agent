package decoy

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var troubles []error
		r := Retry{Trouble: func(err error) { troubles = append(troubles, err) }}
		busy := errors.New("busy")
		pause := func(ctx context.Context) time.Duration {
			begin := time.Now()
			r.Wait(ctx, busy)
			return time.Since(begin)
		}

		var got []time.Duration
		for range 11 {
			got = append(got, pause(t.Context())/time.Millisecond)
		}
		if want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000}; !slices.Equal(got, want) {
			t.Errorf("paused for %d ms, want %d", got, want)
		}

		// It doesn't report a failure that passes quickly, and it reports one that lasts only once.
		if want := []error{busy}; !slices.Equal(troubles, want) {
			t.Errorf("troubles = %v, want %v", troubles, want)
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
		if want := []error{busy, nil}; !slices.Equal(troubles, want) {
			t.Errorf("troubles after a success = %v, want %v", troubles, want)
		}
		for range 7 {
			pause(t.Context())
		}
		r.Reset()
		if len(troubles) != 2 {
			t.Errorf("troubles after a short failure = %v, want no more", troubles)
		}
	})
}
