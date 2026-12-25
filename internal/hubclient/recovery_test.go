package hubclient

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// These tests check that nothing holds up the hits for good, and that the hub hears about it if something does.

// numbered returns the IDs 1 to n.
func numbered(n int) []string {
	var all []string
	for i := range n {
		all = append(all, fmt.Sprint(i+1))
	}
	return all
}

// has returns an answer for requests with this hit in them. All others are stored.
func has(id string, status int, stored *[]string) func(request) (int, string) {
	return func(r request) (int, string) {
		if slices.Contains(r.ids, id) {
			return status, ""
		}
		*stored = append(*stored, r.ids...)
		return 200, ""
	}
}

// A slow connection can't send a full batch in time, however often the agent tries.
func TestSlowConnection(t *testing.T) {
	for name, status := range map[string]int{"timeout": hang, "gateway timeout": 504, "no answer": 0} {
		t.Run(name, func(t *testing.T) {
			var stored []string
			answer := func(r request) (int, string) {
				if len(r.ids) > 5 {
					return status, ""
				}
				stored = append(stored, r.ids...)
				return 200, ""
			}
			run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				pileUp(c, hub, numbered(20), answer)
				pass(time.Minute)
				var sizes []int
				for _, r := range hub.sentHits()[1:] {
					sizes = append(sizes, len(r.ids))
				}
				if want := []int{20, 1, 2, 4, 8, 1, 2, 4, 6, 1, 2, 3}; !slices.Equal(sizes, want) {
					t.Errorf("batches of %v, want %v", sizes, want)
				}
				if !slices.Equal(stored, numbered(20)) {
					t.Errorf("stored %v, want every hit once, in order", stored)
				}
			})
		})
	}
}

// One hit that the hub can't handle must not hold up the others, and must not be lost.
func TestBrokenHit(t *testing.T) {
	for _, status := range []int{500, 502, 503, 599} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var stored []string
			answer := has("2", status, &stored)
			logged := run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				pileUp(c, hub, numbered(4), answer)
				pass(10 * time.Second)
				if want := []string{"1", "3", "4"}; !slices.Equal(stored, want) {
					t.Errorf("stored %v, want %v", stored, want)
				}

				// By now the agent waits a minute between two tries of the broken hit. A new one doesn't wait for that.
				pass(10 * time.Minute)
				before := len(hub.sentHits())
				c.Report(hit("new", 0))
				synctest.Wait()
				if got := ids(hub.sentHits()[before:]); !reflect.DeepEqual(got, [][]string{{"new"}}) {
					t.Errorf("sent %v, want the new hit at once, by itself", got)
				}
				pass(5 * time.Minute)
				if n := len(hub.sentHits()) - before; n < 5 || n > 8 {
					t.Errorf("%d requests in 5 minutes, want about one a minute", n)
				}

				hub.set(always(200))
				pass(time.Minute)
				sent := hub.sentHits()
				if last := sent[len(sent)-1].ids; !slices.Equal(last, []string{"2"}) {
					t.Errorf("the last request has %v, want the broken hit", last)
				}
				pass(5 * time.Minute)
				if now := hub.sentHits(); len(now) != len(sent) {
					t.Errorf("sent %v after everything arrived", ids(now[len(sent):]))
				}
				if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 0 {
					t.Errorf("%d waiting and %d dropped, want none", waiting, dropped)
				}
			})
			if n := strings.Count(logged, "can't handle a hit"); n != 1 || !strings.Contains(logged, "hit=2") {
				t.Errorf("the broken hit is logged %d times, want once: %s", n, logged)
			}
		})
	}
}

// Once a hit that was set aside gets through, the next one doesn't inherit its long waits.
func TestWaitsForAHitSetAsideStartAgain(t *testing.T) {
	run(t, always(500), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		c.Report(hit("a", 0))
		pass(10 * time.Minute) // By now the agent waits a minute between two tries.
		hub.set(always(200))
		pass(2 * time.Minute)
		if waiting, _ := c.queue.counts(); waiting != 0 {
			t.Fatalf("%d hits left, want none", waiting)
		}

		hub.set(always(500))
		before := len(hub.sentHits())
		c.Report(hit("b", 0))
		pass(30 * time.Second) // Tries after about 0, 1, 3, 7 and 15 seconds.
		if n := len(hub.sentHits()) - before; n < 4 || n > 6 {
			t.Errorf("tried %d times in 30 seconds, want about 5", n)
		}
	})
}

// After an outage in which the hub still answered, every hit that was set aside arrives too.
func TestOutageSetsHitsAside(t *testing.T) {
	logged := run(t, always(502), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		for _, id := range numbered(6) {
			c.Report(hit(id, 0))
			pass(30 * time.Second)
		}
		hub.set(always(200))
		pass(3 * time.Minute)
		seen := map[string]bool{}
		for _, r := range hub.sentHits() {
			for _, id := range r.ids {
				seen[id] = true
			}
		}
		if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 0 || len(seen) != 6 {
			t.Errorf("%d waiting, %d dropped, sent %v; want every hit delivered", waiting, dropped, seen)
		}
	})
	if strings.Contains(logged, "can't handle a hit") {
		t.Errorf("the log blames a hit for an outage: %s", logged)
	}
}

// A hit that was set aside can get any other answer the next time.
func TestOtherAnswersToAHitSetAside(t *testing.T) {
	for name, tt := range map[string]struct {
		status        int
		retryAfter    string
		low, high     time.Duration // How long nothing is sent after that.
		left, dropped int
	}{
		"accepted":  {200, "", 0, 0, 0, 0},
		"refused":   {422, "", 0, 0, 0, 1},
		"rejected":  {401, "", time.Minute, time.Minute, 1, 0},
		"slow down": {503, "20", 20 * time.Second, 20 * time.Second, 1, 0},
		"no answer": {0, "", 1600 * time.Millisecond, 2400 * time.Millisecond, 1, 0}, // The second problem in a row.
	} {
		t.Run(name, func(t *testing.T) {
			run(t, always(500), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				c.Report(hit("a", 0))
				synctest.Wait()
				hub.set(func(request) (int, string) { return tt.status, tt.retryAfter })
				for len(hub.sentHits()) < 2 {
					pass(10 * time.Millisecond)
				}
				if waiting, dropped := c.queue.counts(); waiting != tt.left || dropped != tt.dropped {
					t.Errorf("%d waiting and %d dropped, want %d and %d", waiting, dropped, tt.left, tt.dropped)
				}
				hub.set(always(200))
				c.Report(hit("b", 0))
				pass(2 * time.Minute)
				got := hub.sentHits()
				if wait := got[2].after - got[1].after; wait < tt.low || wait > tt.high+10*time.Millisecond {
					t.Errorf("sent the next one after %v, want %v to %v", wait, tt.low, tt.high)
				}
				if waiting, _ := c.queue.counts(); waiting != 0 {
					t.Errorf("%d hits left", waiting)
				}
			})
		})
	}
}

// The hits that were set aside also get a last chance when the agent stops, for as long as it has.
func TestStoppingWithAHitSetAside(t *testing.T) {
	for status, left := range map[int]int{200: 0, 500: 1} {
		var stored []string
		answer := has("broken", 500, &stored)
		logged := run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, stop func()) {
			c.Report(hit("broken", 0))
			pass(time.Hour)
			hub.set(always(status))
			before := len(hub.sentHits())
			stop()
			least, most := 1, 1
			if left > 0 {
				least, most = 4, 7 // The agent waits about a second between tries, and stops within flushTime.
			}
			if got := ids(hub.sentHits()[before:]); len(got) < least || len(got) > most || !slices.Equal(got[0], []string{"broken"}) {
				t.Errorf("%d: sent %v, want the hit %d to %d times", status, got, least, most)
			}
			if waiting, _ := c.queue.counts(); waiting != left {
				t.Errorf("%d: %d hits left, want %d", status, waiting, left)
			}
		})
		if lost := strings.Contains(logged, "hits=1"); lost != (left == 1) {
			t.Errorf("%d: wrong log: %s", status, logged)
		}
	}
}

// A hit that the hub can't handle must not use up the time that the others have when the agent stops.
func TestStoppingWithABrokenHit(t *testing.T) {
	var stored []string
	logged := run(t, always(0), func(t *testing.T, c *Client, hub *fakeHub, stop func()) {
		pileUp(c, hub, numbered(20), has("1", 500, &stored))
		stop()
		if waiting, _ := c.queue.counts(); waiting != 1 || !slices.Equal(stored, numbered(20)[1:]) {
			t.Errorf("stored %v with %d left, want all but the broken hit, once and in order", stored, waiting)
		}
	})
	if !strings.Contains(logged, "hits=1\n") {
		t.Errorf("wrong log: %s", logged)
	}
}

// Hits that were set aside count towards the limit of the queue, and are the first to go.
func TestQueueLimitWithHitsSetAside(t *testing.T) {
	q := newQueue()
	big := func(id string) []item { return []item{{id: id, data: make([]byte, maxQueue/3)}} }
	full := []bool{q.add(big("1")[0]), q.setAside(big("broken 1")), q.setAside(big("broken 2")), q.add(big("2")[0])}
	if want := []bool{false, false, true, false}; !slices.Equal(full, want) {
		t.Errorf("became full: %v, want %v", full, want)
	}
	if waiting, dropped := q.counts(); waiting != 2 || dropped != 2 || q.hasAside() {
		t.Errorf("%d waiting and %d dropped, want the two that were set aside dropped", waiting, dropped)
	}
	for _, want := range []string{"1", "2"} {
		if got := q.take(1); len(got) != 1 || got[0].id != want {
			t.Errorf("took %v, want only %s", got, want)
		}
	}
	if got := append(q.take(math.MaxInt), q.takeAside()...); len(got) != 0 || q.size != 0 {
		t.Errorf("an empty queue has %d hits and %d bytes", len(got), q.size)
	}
}

// The heartbeats must say so when hits don't arrive, whatever the reason.
func TestWarnsWhenNoHitGetsThrough(t *testing.T) {
	for status, says := range map[int]string{
		500: "with status 500", 404: "with status 404", 401: "with status 401", 0: "didn't answer", hang: "didn't answer",
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			run(t, always(200), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				warnings := func(want bool) {
					t.Helper()
					beats := hub.heartbeats()
					got := beats[len(beats)-1].Warnings
					if want && (len(got) != 1 || !strings.Contains(got[0], says)) || !want && len(got) != 0 {
						t.Errorf("after %v: warnings = %q, want one: %v", time.Since(hub.begin), got, want)
					}
				}
				pass(30 * time.Second)
				hub.set(always(status))
				c.Report(hit("a", 0))
				pass(31 * time.Second) // The heartbeat after a minute. It has failed for half a minute.
				warnings(false)
				pass(time.Minute)
				warnings(true)
				pass(time.Hour)
				warnings(true)
				hub.set(always(200))
				pass(2 * time.Minute)
				warnings(false)

				// A short problem now isn't added to the one before.
				hub.set(always(status))
				c.Report(hit("b", 0))
				pass(20 * time.Second)
				hub.set(always(200))
				pass(2 * time.Minute)
				warnings(false)
			})
		})
	}
}

// One broken hit isn't worth a warning while others arrive, but it is if there's nothing else to show that hits work.
func TestWarningAboutABrokenHit(t *testing.T) {
	var stored []string
	run(t, has("broken", 500, &stored), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		c.Report(hit("broken", 0))
		for i := range 20 {
			pass(30 * time.Second)
			c.Report(hit(fmt.Sprint(i), 0))
		}
		pass(time.Second)
		for _, h := range hub.heartbeats() {
			if len(h.Warnings) != 0 {
				t.Errorf("warnings = %q while other hits arrive", h.Warnings)
			}
		}
		pass(5 * time.Minute)
		if beats := hub.heartbeats(); len(beats[len(beats)-1].Warnings) != 1 {
			t.Error("no warning, though only the broken hit was tried for minutes")
		}
		// Once the hub refuses it, nothing is waiting any more.
		hub.set(always(400))
		pass(3 * time.Minute)
		if beats := hub.heartbeats(); len(beats[len(beats)-1].Warnings) != 0 || beats[len(beats)-1].DroppedHits != 1 {
			t.Errorf("wrong heartbeat after the hit was refused: %+v", beats[len(beats)-1])
		}
	})
}
