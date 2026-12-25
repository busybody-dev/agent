package hubclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests use a fake hub and a fake clock, so waits can be checked exactly. real_test.go uses a real server.

const (
	token = "bb_agt_7Kq2xV9mN4pLr8Tz"
	// captured stands for what an attacker sent. It must never be logged.
	captured = "attackers-password"
)

// request is one request the fake hub received.
type request struct {
	after     time.Duration // Since the start of the test.
	heartbeat bool
	ids       []string
	size      int
	list      bool
}

// fakeHub answers requests with whatever answer returns. Status 0 means no answer at all.
type fakeHub struct {
	begin time.Time

	mu       sync.Mutex
	answer   func(r request) (status int, retryAfter string) // For hits.
	beat     func() (status int)                             // For heartbeats. They're accepted if it's nil.
	requests []request
	beats    []protocol.Heartbeat
}

func (f *fakeHub) RoundTrip(r *http.Request) (*http.Response, error) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	got := request{after: time.Since(f.begin), size: len(data), list: data[0] == '['}
	var events []struct{ ID, Event string }
	if got.list {
		err = json.Unmarshal(data, &events)
	} else {
		events = make([]struct{ ID, Event string }, 1)
		err = json.Unmarshal(data, &events[0])
	}
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		got.ids = append(got.ids, e.ID)
		got.heartbeat = e.Event == "heartbeat"
	}
	f.mu.Lock()
	f.requests = append(f.requests, got)
	if got.heartbeat {
		var h protocol.Heartbeat
		_ = json.Unmarshal(data, &h)
		f.beats = append(f.beats, h)
	}
	answer := f.answer
	f.mu.Unlock()

	status, retryAfter := http.StatusNoContent, ""
	switch {
	case !got.heartbeat:
		status, retryAfter = answer(got)
	case f.beat != nil:
		status = f.beat()
	}
	if status == 0 {
		return nil, errors.New("connection refused")
	}
	if status == hang {
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	if err := r.Context().Err(); err != nil { // The agent didn't wait for the answer.
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Retry-After": {retryAfter}},
		Body:       io.NopCloser(strings.NewReader(captured)),
	}, nil
}

// promises checks that every part of the client keeps its promises. Otherwise the agent would think it's stuck.
type promises struct {
	t   *testing.T
	mu  sync.Mutex
	due map[string]time.Time
}

func (p *promises) make(part string, within time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.due == nil {
		p.due = map[string]time.Time{}
	}
	p.check(part)
	p.due[part] = time.Now().Add(within)
}

// check fails the test if the part is late. The caller holds the lock.
func (p *promises) check(part string) {
	if due, ok := p.due[part]; ok && time.Now().After(due) {
		p.t.Errorf("%s is %v late", part, time.Since(due))
	}
}

// checkAll fails the test if a part is late now, or never promised anything.
func (p *promises) checkAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.due) != 2 {
		p.t.Errorf("promises for %v, want one for hits and one for heartbeats", p.due)
	}
	for part := range p.due {
		p.check(part)
	}
}

// hang makes the hub never answer.
const hang = -1

// set changes how the hub answers hits from now on.
func (f *fakeHub) set(answer func(r request) (status int, retryAfter string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

// heartbeats returns the heartbeats so far.
func (f *fakeHub) heartbeats() []protocol.Heartbeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.beats)
}

// sentHits returns the requests that held hits.
func (f *fakeHub) sentHits() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(f.requests), func(r request) bool { return r.heartbeat })
}

// run starts a client against a hub that gives these answers to hits, and accepts heartbeats. After test, it
// stops the client. It returns everything the client logged.
func run(t *testing.T, answer func(r request) (int, string), test func(t *testing.T, c *Client, hub *fakeHub, stop func())) string {
	t.Helper()
	var logged bytes.Buffer
	synctest.Test(t, func(t *testing.T) {
		hub := &fakeHub{begin: time.Now(), answer: answer}
		c := fakeClient(t, &logged)
		c.hitsHTTP.Transport, c.heartbeatsHTTP.Transport = hub, hub
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		p := &promises{t: t}
		go func() {
			defer close(done)
			c.Run(ctx, func() protocol.Heartbeat { return protocol.NewHeartbeat(time.Now()) }, p.make)
		}()
		stop := func() {
			cancel()
			<-done
		}
		defer stop()
		test(t, c, hub, stop)
		if ctx.Err() == nil {
			p.checkAll()
		}
	})
	if strings.Contains(logged.String(), token) || strings.Contains(logged.String(), captured) {
		t.Errorf("the log has a secret in it: %s", logged.String())
	}
	return logged.String()
}

func fakeClient(t *testing.T, logged io.Writer) *Client {
	t.Helper()
	cfg := config.Config{
		Token: config.NewSecret(token), Hub: "https://hub.example", Name: "fake-db-01", Address: "192.0.2.40",
	}
	c, err := newClient(cfg, "2026.1225.1", slog.New(slog.NewTextHandler(logged, nil)), http.ProxyURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// hit makes a hit that captured size bytes. Its ID says which one it is.
func hit(id string, size int) protocol.Hit {
	h := protocol.NewHit(time.Now())
	h.ID = id
	h.Detail = protocol.Capture{BytesIn: size, Bytes: append([]byte(captured), make([]byte, size)...)}
	return h
}

func always(status int) func(request) (int, string) {
	return func(request) (int, string) { return status, "" }
}

// ids returns the IDs in each request.
func ids(requests []request) [][]string {
	var all [][]string
	for _, r := range requests {
		all = append(all, r.ids)
	}
	return all
}

// pass lets time pass, and then lets the client finish what it's doing.
func pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestHitIsSentAtOnce(t *testing.T) {
	run(t, always(204), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		pass(7 * time.Second)
		c.Report(hit("a", 0))
		synctest.Wait()
		got := hub.sentHits()
		if len(got) != 1 || got[0].after != 7*time.Second || got[0].list || got[0].ids[0] != "a" {
			t.Errorf("got %+v, want one event at once", got)
		}
		pass(time.Hour)
		if again := hub.sentHits(); len(again) != 1 {
			t.Errorf("an accepted hit was sent %d times", len(again))
		}
	})
}

// Hits that arrive while a request is on its way go together in the next one, in order.
func TestBurstIsSentTogether(t *testing.T) {
	slow := func(request) (int, string) {
		time.Sleep(time.Second)
		return 200, ""
	}
	run(t, slow, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		c.Report(hit("a", 0))
		synctest.Wait()
		for _, id := range []string{"b", "c", "d"} {
			c.Report(hit(id, 0))
		}
		pass(5 * time.Second)
		got := hub.sentHits()
		if want := [][]string{{"a"}, {"b", "c", "d"}}; !reflect.DeepEqual(ids(got), want) || !got[1].list {
			t.Errorf("sent %v, want %v", ids(got), want)
		}
	})
}

func TestBodyLimit(t *testing.T) {
	const count = 40
	first := true
	answer := func(request) (int, string) {
		if first { // Let them all pile up.
			first = false
			return 429, "1"
		}
		return 200, ""
	}
	run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		c.Report(hit("first", 0))
		synctest.Wait()
		for i := range count {
			c.Report(hit(fmt.Sprint(i), protocol.MaxCapture))
		}
		pass(time.Minute)
		var sent []string
		for _, r := range hub.sentHits()[1:] {
			if r.size > 1<<20 {
				t.Errorf("a body has %d bytes, want at most 1 MiB", r.size)
			}
			sent = append(sent, r.ids...)
		}
		if n := len(hub.sentHits()); n != 5 { // The first, and 40 hits of about 88 KB in 4 more.
			t.Errorf("%d requests, want 5", n)
		}
		if len(sent) != count+1 || sent[0] != "first" || sent[count] != fmt.Sprint(count-1) {
			t.Errorf("sent %v", sent)
		}
	})
}

// With many small hits, what's between them counts too.
func TestBodyLimitWithSmallHits(t *testing.T) {
	q := newQueue()
	const data = `{"id":"0123456789"}`
	for range maxBody / len(data) {
		q.add(item{data: []byte(data)})
	}
	if n := len(body(q.take(math.MaxInt))); n > maxBody || n < maxBody-2*len(data) {
		t.Errorf("the body has %d bytes, want nearly %d and not more", n, maxBody)
	}
}

// waits returns the time between requests.
func waits(requests []request) []time.Duration {
	var all []time.Duration
	for i := 1; i < len(requests); i++ {
		all = append(all, requests[i].after-requests[i-1].after)
	}
	return all
}

func TestTemporaryProblems(t *testing.T) {
	for _, status := range []int{0, 302, 404, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			logged := run(t, always(status), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				c.Report(hit("a", 0))
				pass(10 * time.Minute)
				got := waits(hub.sentHits())
				for i, seconds := range []float64{1, 2, 4, 8, 16, 32, 60, 60, 60} {
					low, high := 0.8*seconds, min(1.2*seconds, 60)
					if s := got[i].Seconds(); s < low || s > high {
						t.Errorf("wait %d is %v, want %v to %v seconds", i+1, got[i], low, high)
					}
				}

				hub.set(always(200))
				pass(time.Minute)
				hub.set(always(status))
				before := len(hub.sentHits())
				c.Report(hit("b", 0))
				pass(1500 * time.Millisecond)
				if n := len(hub.sentHits()) - before; n != 2 {
					t.Errorf("%d attempts, want the waits to start again from 1 second", n)
				}
				hub.set(always(200))
				pass(time.Minute)
				if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 0 {
					t.Errorf("%d waiting and %d dropped, want every hit delivered", waiting, dropped)
				}
			})
			// Two outages, each logged once when it starts and once when it ends.
			if n := strings.Count(logged, "level=ERROR"); n != 2 {
				t.Errorf("%d errors in the log, want 2: %s", n, logged)
			}
			if n := strings.Count(logged, "can be reached again"); n != 2 {
				t.Errorf("%d recoveries in the log, want 2: %s", n, logged)
			}
		})
	}
}

func TestWaitsVary(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 20 {
		failures := 0
		seen[backoff(&failures)] = true
	}
	if len(seen) < 2 {
		t.Error("every agent would come back at the same moment")
	}
}

func TestRejectedToken(t *testing.T) {
	for _, status := range []int{401, 403} {
		logged := run(t, always(status), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
			c.Report(hit("a", 0))
			pass(3*time.Minute + time.Second)
			got := hub.sentHits()
			if want := []time.Duration{time.Minute, time.Minute, time.Minute}; !slices.Equal(waits(got), want) {
				t.Errorf("waits = %v, want %v", waits(got), want)
			}
			hub.set(always(200))
			pass(time.Minute)
			if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 0 {
				t.Errorf("%d waiting and %d dropped, want the hit delivered", waiting, dropped)
			}
		})
		if !strings.Contains(logged, "The hub rejected the token") || strings.Count(logged, "level=ERROR") != 1 {
			t.Errorf("wrong log: %s", logged)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for value, want := range map[string]time.Duration{"30": 30 * time.Second, "0": time.Second, "86400": 5 * time.Minute} {
		for _, status := range []int{429, 503} {
			answer := func(request) (int, string) { return status, value }
			run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
				c.Report(hit("a", 0))
				pass(2*want + time.Millisecond)
				if got := waits(hub.sentHits()); !slices.Equal(got, []time.Duration{want, want}) {
					t.Errorf("%d with Retry-After %s: waits = %v, want %v", status, value, got, want)
				}
			})
		}
	}
}

// pileUp reports hits while the hub asks for a pause, so that they're sent together a second later.
func pileUp(c *Client, hub *fakeHub, hits []string, answer func(request) (int, string)) {
	hub.set(func(request) (int, string) { return 429, "1" })
	c.Report(hit(hits[0], 0))
	synctest.Wait()
	for _, id := range hits[1:] {
		c.Report(hit(id, 0))
	}
	hub.set(answer)
}

// Only what the hub refuses is dropped. Everything else in the same batch still arrives, once.
func TestInvalidHits(t *testing.T) {
	for _, status := range []int{400, 413, 422} {
		var stored []string
		answer := func(r request) (int, string) {
			for _, id := range r.ids {
				if strings.HasPrefix(id, "bad") {
					return status, ""
				}
			}
			stored = append(stored, r.ids...)
			return 200, ""
		}
		logged := run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
			pileUp(c, hub, []string{"1", "2", "bad1", "3", "4", "5", "6", "bad2", "7"}, answer)
			pass(time.Minute)
			if want := []string{"1", "2", "3", "4", "5", "6", "7"}; !slices.Equal(stored, want) {
				t.Errorf("stored %v, want %v", stored, want)
			}
			if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 2 {
				t.Errorf("%d waiting and %d dropped, want 0 and 2", waiting, dropped)
			}
		})
		for _, id := range []string{"hit=bad1", "hit=bad2", fmt.Sprint("status=", status)} {
			if !strings.Contains(logged, id) {
				t.Errorf("the log doesn't mention %s: %s", id, logged)
			}
		}
	}
}

// The hub can go down halfway through a batch that's being split.
func TestProblemWhileSplitting(t *testing.T) {
	for _, down := range []int{2, 3} { // Which request fails: the first half, or the second.
		n := 0
		answer := func(request) (int, string) {
			n++
			switch n {
			case 1:
				return 400, ""
			case down:
				return 500, ""
			}
			return 200, ""
		}
		run(t, answer, func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
			pileUp(c, hub, []string{"1", "2", "3", "4"}, answer)
			pass(time.Minute)
			want := [][]string{{"1"}, {"1", "2", "3", "4"}, {"1", "2"}, {"1"}, {"2", "3"}, {"4"}}
			if down == 3 {
				want = [][]string{{"1"}, {"1", "2", "3", "4"}, {"1", "2"}, {"3", "4"}, {"3"}, {"4"}}
			}
			if got := ids(hub.sentHits()); !reflect.DeepEqual(got, want) {
				t.Errorf("sent %v, want %v", got, want)
			}
			if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 0 {
				t.Errorf("%d waiting and %d dropped, want none", waiting, dropped)
			}
		})
	}
}

// However long the hub is away, the agent uses a limited amount of memory and never holds up a decoy.
func TestQueueLimit(t *testing.T) {
	const count = 1000
	logged := run(t, always(hang), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		begin := time.Now()
		for i := range count {
			c.Report(hit(fmt.Sprint(i), protocol.MaxCapture))
		}
		if waited := time.Since(begin); waited != 0 {
			t.Errorf("reporting took %v, want no wait", waited)
		}
		pass(10500 * time.Millisecond) // The first request gave up, and its hits are back in the queue.
		waiting, dropped := c.queue.counts()
		c.queue.mu.Lock()
		size := c.queue.size
		c.queue.mu.Unlock()
		if waiting+dropped != count || size > maxQueue || size < maxQueue-100<<10 {
			t.Errorf("%d waiting in %d bytes, %d dropped, want a full queue", waiting, size, dropped)
		}

		hub.set(always(200))
		pass(time.Minute)
		got := hub.sentHits()
		last := got[len(got)-1].ids
		if last[len(last)-1] != fmt.Sprint(count-1) {
			t.Errorf("the last hit sent is %s, want the newest", last[len(last)-1])
		}
		if beats := hub.heartbeats(); beats[len(beats)-1].DroppedHits != dropped {
			t.Errorf("the heartbeat says %d dropped, want %d", beats[len(beats)-1].DroppedHits, dropped)
		}
		if _, now := c.queue.counts(); now != dropped {
			t.Errorf("%d dropped after the hub came back, want still %d", now, dropped)
		}
	})
	if n := strings.Count(logged, "Too many hits"); n != 1 {
		t.Errorf("the full queue is logged %d times, want once", n)
	}
}

func TestQueueFillsUpAgain(t *testing.T) {
	q := newQueue()
	big := item{data: make([]byte, maxQueue/2)}
	var full []bool
	for range 4 {
		full = append(full, q.add(big))
	}
	for len(q.take(math.MaxInt)) > 0 {
	}
	full = append(full, q.add(big), q.putBack([]item{big}))
	if want := []bool{false, true, false, false, false, true}; !slices.Equal(full, want) {
		t.Errorf("became full: %v, want %v", full, want)
	}
	for len(q.take(math.MaxInt)) > 0 {
	}
	if q.size != 0 || len(q.items) != 0 {
		t.Errorf("an empty queue has %d hits and %d bytes", len(q.items), q.size)
	}
}

// A hit that's gone from the queue must not stay in memory, or the limit means nothing.
func TestQueueFreesMemory(t *testing.T) {
	q := newQueue()
	q.add(item{data: make([]byte, 10)})
	slots := q.items
	q.take(math.MaxInt)
	if slots[0].data != nil {
		t.Error("the queue still holds a hit that was taken")
	}
}

// Whatever the order, putting hits back must not change the slice the caller still has.
func TestPutBackKeepsOrder(t *testing.T) {
	q := newQueue()
	batch := []item{{id: "1"}, {id: "2"}, {id: "3"}, {id: "4"}}
	q.add(item{id: "5"})
	q.putBack(batch[:2])
	if batch[2].id != "3" {
		t.Error("putting hits back changed the others")
	}
	var got []string
	for _, i := range q.take(math.MaxInt) {
		got = append(got, i.id)
	}
	if want := []string{"1", "2", "5"}; !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
}

// A hub that never answers must not hold up the heartbeats.
func TestHangingHub(t *testing.T) {
	run(t, always(hang), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		c.Report(hit("a", 0))
		pass(2*time.Minute + time.Second)
		if got := waits(hub.sentHits())[0]; got < 10800*time.Millisecond || got > 11200*time.Millisecond {
			t.Errorf("tried again after %v, want 10 seconds and a short wait", got)
		}
		var beats []time.Duration
		hub.mu.Lock()
		defer hub.mu.Unlock()
		for _, r := range hub.requests {
			if r.heartbeat {
				beats = append(beats, r.after)
			}
		}
		if want := []time.Duration{0, time.Minute, 2 * time.Minute}; !slices.Equal(beats, want) {
			t.Errorf("heartbeats at %v, want %v", beats, want)
		}
	})
}

// A heartbeat that gets no answer must not hold up the hits, or the next heartbeat.
func TestHangingHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := &fakeHub{begin: time.Now(), answer: always(200), beat: func() int { return hang }}
		c := fakeClient(t, io.Discard)
		c.hitsHTTP.Transport, c.heartbeatsHTTP.Transport = hub, hub
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		p := &promises{t: t}
		go func() {
			defer close(done)
			c.Run(ctx, func() protocol.Heartbeat { return protocol.NewHeartbeat(time.Now()) }, p.make)
		}()
		pass(5 * time.Second) // The first heartbeat is still waiting for an answer.
		c.Report(hit("a", 0))
		synctest.Wait()
		if got := hub.sentHits(); len(got) != 1 || got[0].after != 5*time.Second {
			t.Errorf("got %+v, want the hit at once", got)
		}
		pass(time.Minute)
		if n := len(hub.heartbeats()); n != 2 {
			t.Errorf("%d heartbeats, want 2", n)
		}
		p.checkAll()
		cancel()
		<-done
	})
}

// recovers returns answers from a hub that has a problem a few times, and then works.
func recovers(status int, retryAfter string, times int) func(request) (int, string) {
	return func(request) (int, string) {
		if times--; times >= 0 {
			return status, retryAfter
		}
		return 200, ""
	}
}

// breaks returns answers from a hub that accepts one request, and then has a problem.
func breaks() func(request) (int, string) {
	accepted := false
	return func(request) (int, string) {
		if !accepted {
			accepted = true
			return 200, ""
		}
		return 500, ""
	}
}

// The agent has a few seconds to send what's left, however long the hub has had a problem.
func TestStopping(t *testing.T) {
	for name, tt := range map[string]struct {
		answer func(request) (int, string)
		// Stopping takes this long. The waits between attempts are random.
		least, most time.Duration
		left        int
	}{
		"hub works":                 {always(200), 0, 0, 0},
		"hub fails":                 {always(500), flushTime - 1200*time.Millisecond, flushTime, 23},
		"hub can't be reached":      {always(0), flushTime - 1200*time.Millisecond, flushTime, 23},
		"hub hangs":                 {always(hang), flushTime, flushTime, 23},
		"token is rejected":         {always(401), 0, 0, 23}, // The next attempt would come too late.
		"hub wants a long wait":     {func(request) (int, string) { return 429, "5" }, 0, 0, 23},
		"hub wants a short wait":    {recovers(429, "2", 2), 4 * time.Second, 4 * time.Second, 0},
		"hub recovers":              {recovers(500, "", 2), 1600 * time.Millisecond, 2400 * time.Millisecond, 0},
		"hub works, and then fails": {breaks(), flushTime - 1200*time.Millisecond, flushTime, 9},
	} {
		t.Run(name, func(t *testing.T) {
			logged := run(t, always(500), func(t *testing.T, c *Client, hub *fakeHub, stop func()) {
				pileUp(c, hub, []string{"1", "2", "3"}, tt.answer)
				for i := range 20 {
					c.Report(hit(fmt.Sprint("big", i), protocol.MaxCapture)) // More than fits in one request.
				}
				begin := time.Now()
				stop()
				if took := time.Since(begin); took < tt.least || took > tt.most {
					t.Errorf("stopping took %v, want %v to %v", took, tt.least, tt.most)
				}
				if waiting, _ := c.queue.counts(); waiting != tt.left {
					t.Errorf("%d hits left, want %d", waiting, tt.left)
				}
			})
			if tt.left > 0 != strings.Contains(logged, fmt.Sprintf("hits=%d\n", tt.left)) || tt.left == 0 && strings.Contains(logged, "are lost") {
				t.Errorf("want %d lost hits in the log: %s", tt.left, logged)
			}
		})
	}
}

// The hub may already have the hits of a request that's on its way, so it gets a few seconds to finish.
func TestStoppingDuringARequest(t *testing.T) {
	slow := func(request) (int, string) {
		time.Sleep(3 * time.Second)
		return 200, ""
	}
	for name, tt := range map[string]struct {
		answer func(request) (int, string)
		took   time.Duration
		left   int
	}{
		"slow hub":    {slow, 3 * time.Second, 0},
		"hanging hub": {always(hang), flushTime, 1},
	} {
		logged := run(t, tt.answer, func(t *testing.T, c *Client, hub *fakeHub, stop func()) {
			c.Report(hit("a", 0))
			synctest.Wait()
			begin := time.Now()
			stop()
			if took := time.Since(begin); took != tt.took {
				t.Errorf("%s: stopping took %v, want %v", name, took, tt.took)
			}
			if waiting, _ := c.queue.counts(); waiting != tt.left {
				t.Errorf("%s: %d hits left, want %d", name, waiting, tt.left)
			}
			if got := ids(hub.sentHits()); tt.left == 0 && !reflect.DeepEqual(got, [][]string{{"a"}}) {
				t.Errorf("%s: sent %v, want the hit once", name, got)
			}
		})
		if lost := strings.Contains(logged, "hits=1"); lost != (tt.left == 1) || strings.Contains(logged, "can't be reached") {
			t.Errorf("%s: the log says %s", name, logged)
		}
	}
}

func TestHeartbeat(t *testing.T) {
	var logged bytes.Buffer
	synctest.Test(t, func(t *testing.T) {
		statuses := []int{204, 500, 401, 200}
		hub := &fakeHub{begin: time.Now()}
		hub.beat = func() int { return statuses[len(hub.heartbeats())-1] }
		c := fakeClient(t, &logged)
		c.hitsHTTP.Transport, c.heartbeatsHTTP.Transport = hub, hub
		c.queue.drop(3)
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			time.Sleep(3*time.Minute + time.Second)
			cancel()
		}()
		c.Run(ctx, func() protocol.Heartbeat {
			h := protocol.NewHeartbeat(time.Now())
			h.DroppedHits = 4 // Lost by a decoy.
			h.Tags = append(h.Tags, "env=prod")
			return h
		}, (&promises{t: t}).make)

		var at []time.Duration
		seen := map[string]bool{}
		for i, h := range hub.beats {
			at = append(at, hub.requests[i].after)
			seen[h.ID] = true
			if h.Event != "heartbeat" || h.Agent != "fake-db-01" || h.Version != "2026.1225.1" ||
				h.Address != "192.0.2.40" || h.DroppedHits != 7 || !slices.Equal(h.Tags, []string{"env=prod"}) {
				t.Errorf("wrong heartbeat: %+v", h)
			}
		}
		// One that fails isn't sent again. The next one replaces it.
		if want := []time.Duration{0, time.Minute, 2 * time.Minute, 3 * time.Minute}; !slices.Equal(at, want) || len(seen) != 4 {
			t.Errorf("heartbeats at %v, want %v", at, want)
		}
	})
	for _, want := range []string{"The hub has a problem", "The hub rejected the token", "can be reached again", "sending=heartbeats"} {
		if strings.Count(logged.String(), want) == 0 {
			t.Errorf("the log doesn't say %q: %s", want, logged.String())
		}
	}
}

// These can't happen, but if they ever do, the agent must say so and go on.
func TestUnwritableEvents(t *testing.T) {
	var logged bytes.Buffer
	c := fakeClient(t, &logged)
	h := protocol.NewHit(time.Now())
	h.Detail = func() {}
	c.Report(h)
	if waiting, dropped := c.queue.counts(); waiting != 0 || dropped != 1 {
		t.Errorf("%d waiting and %d dropped, want 0 and 1", waiting, dropped)
	}
	c.sendHeartbeat(t.Context(), protocol.Heartbeat{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
	if n := strings.Count(logged.String(), "report this bug"); n != 2 {
		t.Errorf("logged %d problems, want 2: %s", n, logged.String())
	}
}

func TestManyDecoysAtOnce(t *testing.T) {
	const decoys, each = 20, 50
	run(t, always(200), func(t *testing.T, c *Client, hub *fakeHub, _ func()) {
		var reporting sync.WaitGroup
		for d := range decoys {
			reporting.Go(func() {
				for i := range each {
					c.Report(hit(fmt.Sprint(d, "-", i), 10))
				}
			})
		}
		reporting.Wait()
		pass(time.Second)
		seen := map[string]bool{}
		for _, r := range hub.sentHits() {
			for _, id := range r.ids {
				seen[id] = true
			}
		}
		if len(seen) != decoys*each {
			t.Errorf("%d hits arrived, want %d", len(seen), decoys*each)
		}
	})
}

func TestNewWithABrokenHub(t *testing.T) {
	if _, err := New(config.Config{Hub: "https://\x00"}, "", slog.Default()); err == nil {
		t.Error("no error")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"1":                             time.Second,
		"120":                           2 * time.Minute,
		"300":                           5 * time.Minute,
		"301":                           5 * time.Minute,
		"4294967295":                    5 * time.Minute,
		"Fri, 25 Dec 2026 12:00:30 GMT": 30 * time.Second,
		"Fri, 25 Dec 2026 11:00:00 GMT": time.Second, // In the past.
		"Fri, 25 Dec 2099 11:00:00 GMT": 5 * time.Minute,
		"":                              0,
		"-5":                            0,
		"1.5":                           0,
		"soon":                          0,
		"99999999999999999999":          0,
	} {
		if got, ok := parseRetryAfter(value, now); got != want || ok != (want != 0) {
			t.Errorf("parseRetryAfter(%q) = %v, %v; want %v", value, got, ok, want)
		}
	}
}

// The agent must do what the table in the docs says for every status.
func TestAnswersMatchDocs(t *testing.T) {
	doc, err := os.ReadFile("../../docs/protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]kind{
		"Removes them from its queue": accepted,
		"Splits the batch in half and tries each part, until only the invalid events are left. Drops those": refused,
		"Splits the batch. Drops a single event that is still too large":                                    refused,
		"Keeps its hits and tries again every minute":                                                       rejected,
		"Waits as long as `Retry-After` says, up to 5 minutes":                                              slowDown,
		"Tries again after 1 second, doubling up to 60 seconds, with some random variation":                 temporary,
	}
	const other = "Anything else, or no answer"
	documented := map[string]kind{}
	_, section, _ := strings.Cut(string(doc), "\n## Responses\n")
	section, _, _ = strings.Cut(section, "\n## ")
	for _, row := range regexp.MustCompile(`(?m)^\| (.+?) +\| .+? +\| (.+?) +\|$`).FindAllStringSubmatch(section, -1)[2:] {
		action, ok := actions[row[2]]
		if !ok {
			t.Errorf("this test doesn't know what the agent should do for %q", row[2])
		}
		for _, status := range strings.Split(row[1], ", `") {
			documented[strings.Trim(strings.TrimPrefix(status, "Any "), "`")] = action
		}
	}
	if _, ok := documented[other]; !ok {
		t.Errorf("the docs have no row for %q", other)
	}
	for status := range 1000 {
		want, ok := documented[strconv.Itoa(status)]
		if !ok {
			want, ok = documented[fmt.Sprintf("%dxx", status/100)]
		}
		if !ok {
			want = documented[other]
		}
		if got := classify(status, "7", time.Now()).kind; got != want {
			t.Errorf("status %d: got kind %d, and the docs say %d", status, got, want)
		}
		if want == slowDown {
			want = temporary
		}
		if got := classify(status, "", time.Now()).kind; got != want {
			t.Errorf("status %d without Retry-After: got kind %d, and the docs say %d", status, got, want)
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(section), " "),
		"Without `Retry-After`, `429` and `503` are treated as temporary problems.") {
		t.Error("the docs don't say what the agent does without Retry-After")
	}
}

// Whatever a hub answers, the agent never stops for longer than 5 minutes and never sends without a pause.
func FuzzAnswer(f *testing.F) {
	f.Add(429, "30")
	f.Add(503, "Fri, 25 Dec 2026 12:00:30 GMT")
	f.Add(200, "")
	f.Fuzz(func(t *testing.T, status int, retryAfter string) {
		a := classify(status, retryAfter, time.Now())
		if a.kind == slowDown && (a.retryAfter < firstRetry || a.retryAfter > maxRetryAfter) {
			t.Errorf("wait = %v", a.retryAfter)
		}
		if (a.kind == accepted) != (status >= 200 && status <= 299) {
			t.Errorf("status %d is %v", status, a.kind)
		}
	})
}
