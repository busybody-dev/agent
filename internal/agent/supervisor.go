package agent

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/decoy/httpdecoy"
	"github.com/busybody-dev/agent/internal/decoy/sshdecoy"
	"github.com/busybody-dev/agent/internal/decoy/tcpdecoy"
	"github.com/busybody-dev/agent/internal/decoy/udpdecoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

// retryEvery is the wait before trying again to open a port.
const retryEvery = 30 * time.Second

// listenFunc opens a decoy's port.
type listenFunc func(port uint16) (decoy.Decoy, error)

// listeners holds every type of decoy.
var listeners = map[config.DecoyType]listenFunc{
	config.SSH:  listener(sshdecoy.Listen),
	config.TCP:  listener(tcpdecoy.Listen),
	config.UDP:  listener(udpdecoy.Listen),
	config.HTTP: listener(httpdecoy.Listen),
}

// listener makes the Listen functions of all decoys look the same.
func listener[D decoy.Decoy](listen func(uint16) (D, error)) listenFunc {
	return func(port uint16) (decoy.Decoy, error) { return listen(port) }
}

// supervisor keeps one decoy running, and knows how it's doing.
type supervisor struct {
	typ    config.DecoyType
	port   uint16
	listen listenFunc
	conns  int // The most connections to have open at once.
	log    *slog.Logger

	mu    sync.Mutex
	decoy decoy.Decoy // nil when the port isn't open.
	// reason says why the decoy doesn't work. It's empty if it does.
	reason string
	// dropped is how many hits this decoy lost, and droppedBefore how many it lost before its port was last
	// opened. The operating system starts counting again for every port that's opened.
	dropped, droppedBefore int
}

func newSupervisor(d config.Decoy, listen listenFunc, conns int, log *slog.Logger) *supervisor {
	return &supervisor{typ: d.Type, port: d.Port, listen: listen, conns: conns, log: log.With("decoy", d.Type, "port", d.Port)}
}

// open tries once to open the decoy's port.
func (s *supervisor) open() {
	d, err := s.listen(s.port)
	if err != nil {
		s.fail(err)
		return
	}
	if tcp, ok := d.(*decoy.TCP); ok {
		tcp.Limit = s.conns
	}
	s.mu.Lock()
	s.decoy, s.reason = d, ""
	s.mu.Unlock()
	s.log.Info("The decoy is listening.")
}

// fail remembers why the decoy doesn't work, and logs it unless that's already known.
func (s *supervisor) fail(err error) {
	reason := decoy.Reason(err)
	s.mu.Lock()
	known := s.reason == reason
	s.decoy, s.reason = nil, reason
	s.droppedBefore += s.dropped
	s.dropped = 0
	s.mu.Unlock()
	if !known {
		s.log.Error("The decoy can't use its port. The others keep running, and the agent keeps trying. Check that "+
			"no other program uses the port, and that the agent is allowed to open it.", "reason", reason)
	}
}

// trouble remembers and logs that the port is open but the decoy can't read what arrives there, or with nil that it
// can again.
func (s *supervisor) trouble(err error) {
	reason := ""
	if err != nil {
		reason = decoy.Reason(err)
	}
	s.mu.Lock()
	s.reason = reason
	s.mu.Unlock()
	if err == nil {
		s.log.Info("The decoy works again.")
		return
	}
	s.log.Error("The decoy's port is open, but the decoy can't read what arrives there. It keeps trying. Check that "+
		"the agent is allowed enough open files, and that the machine has enough memory.", "reason", reason)
}

// run serves the decoy until ctx is done. While the decoy doesn't work, it keeps trying to open the port.
func (s *supervisor) run(ctx context.Context, report func(protocol.Hit)) {
	for {
		s.mu.Lock()
		d := s.decoy
		s.mu.Unlock()
		if d != nil {
			err := d.Serve(ctx, report, s.trouble)
			if ctx.Err() != nil {
				return
			}
			s.fail(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
			s.open()
		}
	}
}

// status returns what a heartbeat says about the decoy. The warning is empty if there is none.
func (s *supervisor) status() (status protocol.DecoyStatus, dropped int, warning string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status = protocol.DecoyStatus{Type: string(s.typ), Port: s.port, Status: protocol.Listening}
	if s.decoy == nil || s.reason != "" {
		status.Status, status.Error = protocol.Failed, s.reason
	}
	if s.decoy == nil {
		return status, s.droppedBefore, ""
	}
	n, err := s.decoy.Dropped()
	if err != nil {
		warning = fmt.Sprintf("The number of hits lost by the %s decoy on port %d is unknown: %s", s.typ, s.port,
			decoy.Reason(err))
	} else {
		s.dropped = n
	}
	return status, s.droppedBefore + s.dropped, warning
}
