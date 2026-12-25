package hubclient

import (
	"log/slog"
	"strconv"
	"time"
)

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
