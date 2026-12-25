package hubclient

import (
	"log/slog"
	"strconv"
	"sync"
	"time"
)

// warnAfter is how long hits have to keep failing before the heartbeats warn about it.
const warnAfter = time.Minute

// kind is what an answer from the hub means for the agent.
type kind int

const (
	temporary kind = iota // Try again after a while.
	accepted              // The hub has it.
	refused               // Something in the request is invalid.
	rejected              // The token is wrong.
	slowDown              // Try again when the hub says so.
)

// answer is the hub's answer to one request, or the reason there is none.
type answer struct {
	kind       kind
	status     int
	retryAfter time.Duration
	err        error
}

// broken says that the hub got the request, but couldn't handle it.
func (a answer) broken() bool { return a.kind == temporary && a.status >= 500 }

// state remembers whether sending works, so that a problem is logged once and not at every attempt.
type state struct {
	log     *slog.Logger
	problem string
}

func (s *state) ok() {
	if s.problem != "" {
		s.problem = ""
		s.log.Info("The hub can be reached again.")
	}
}

func (s *state) failed(a answer) {
	// The text of an error can differ every time, so it doesn't count as a new problem.
	problem := strconv.Itoa(a.status)
	if s.problem == problem {
		return
	}
	s.problem = problem

	switch {
	case a.err != nil:
		s.log.Error("The hub can't be reached. The agent keeps trying. Check that this machine can connect to "+
			"the hub, directly or through its proxy, and that the hub setting is right.", "error", a.err)
	case a.kind == rejected:
		s.log.Error("The hub rejected the token. The agent keeps trying. Copy the token from the hub again, set "+
			"it, and restart the agent.", "status", a.status)
	case a.status >= 300 && a.status <= 399:
		s.log.Error("The hub answered with a redirect. The agent never follows one, to protect the token. Set hub "+
			"to the final address.", "status", a.status)
	default:
		s.log.Error("The hub has a problem. The agent keeps trying.", "status", a.status)
	}
}

// delivery remembers since when no hit gets through. Hits and heartbeats are sent separately, so without this the hub
// could see a healthy agent whose hits never arrive. It's safe to use from several goroutines at once.
type delivery struct {
	mu     sync.Mutex
	since  time.Time // The first failure since a hit got through. It's zero if there is none.
	status int       // Of the last failure, or 0 if there was no answer.
}

func (d *delivery) ok() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.since = time.Time{}
}

func (d *delivery) failed(a answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.since.IsZero() {
		d.since = time.Now()
	}
	d.status = a.status
}

// warnings returns what a heartbeat says about it: one warning, or none.
func (d *delivery) warnings() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.since.IsZero() || time.Since(d.since) < warnAfter {
		return nil
	}
	last := "The hub didn't answer the last try."
	if d.status != 0 {
		last = "The hub answered the last try with status " + strconv.Itoa(d.status) + "."
	}
	return []string{"Hits aren't reaching the hub, although this heartbeat does. The agent keeps them and keeps trying. " +
		last + " Check the hub, and the agent's log."}
}
