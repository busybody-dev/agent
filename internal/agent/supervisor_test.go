package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

// fakeDecoy is a decoy that works until broken gets an error.
type fakeDecoy struct {
	broken     chan error
	trouble    func(error) // What Serve got.
	dropped    int
	droppedErr error
}

func (d *fakeDecoy) Serve(ctx context.Context, report func(protocol.Hit), trouble func(error)) error {
	d.trouble = trouble
	report(protocol.Hit{ID: "from the decoy"})
	select {
	case <-ctx.Done():
		return nil
	case err := <-d.broken:
		return err
	}
}

func (d *fakeDecoy) Dropped() (int, error) { return d.dropped, d.droppedErr }

// supervise runs a supervisor on a fake clock. Every attempt to open the port takes the next of results, which
// are errors or decoys. It returns what was logged.
func supervise(t *testing.T, results []any, test func(t *testing.T, s *supervisor, attempts func() []time.Duration)) string {
	t.Helper()
	var logged bytes.Buffer
	synctest.Test(t, func(t *testing.T) {
		for _, result := range results {
			if d, ok := result.(*fakeDecoy); ok {
				d.broken = make(chan error, 1) // The fake clock only works with channels made here.
			}
		}
		begin := time.Now()
		var attempts []time.Duration
		listen := func(port uint16) (decoy.Decoy, error) {
			if port != 161 {
				t.Errorf("opened port %d, want 161", port)
			}
			attempts = append(attempts, time.Since(begin))
			next := results[min(len(attempts), len(results))-1]
			if err, ok := next.(error); ok {
				return nil, err
			}
			return next.(decoy.Decoy), nil
		}
		s := newSupervisor(config.Decoy{Type: config.UDP, Port: 161}, listen, decoy.MaxConns, slog.New(slog.NewTextHandler(&logged, nil)))
		s.open()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.run(ctx, func(protocol.Hit) {})
		}()
		synctest.Wait()
		test(t, s, func() []time.Duration { return attempts })
		// Stopping must work at once, whatever the decoy is doing.
		stopping := time.Now()
		cancel()
		<-done
		if took := time.Since(stopping); took != 0 {
			t.Errorf("stopping took %v", took)
		}
	})
	return logged.String()
}

func pass(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func wantStatus(t *testing.T, s *supervisor, status protocol.Status, reason string, dropped int) {
	t.Helper()
	got, n, warning := s.status()
	want := protocol.DecoyStatus{Type: "udp", Port: 161, Status: status, Error: reason}
	if got != want || n != dropped || warning != "" {
		t.Errorf("status = %+v with %d dropped and warning %q, want %+v with %d dropped", got, n, warning, want, dropped)
	}
}

func TestFailedPortIsTriedAgain(t *testing.T) {
	logged := supervise(t, []any{syscall.EADDRINUSE, syscall.EADDRINUSE, syscall.EACCES, &fakeDecoy{}},
		func(t *testing.T, s *supervisor, attempts func() []time.Duration) {
			wantStatus(t, s, protocol.Failed, "address in use", 0)
			pass(70 * time.Second)
			wantStatus(t, s, protocol.Failed, "permission denied", 0)
			pass(20 * time.Second)
			wantStatus(t, s, protocol.Listening, "", 0)
			pass(time.Hour)
			if want := []time.Duration{0, 30 * time.Second, time.Minute, 90 * time.Second}; !slices.Equal(attempts(), want) {
				t.Errorf("tried at %v, want %v", attempts(), want)
			}
		})
	// The same reason is logged once, however long it lasts.
	if n := strings.Count(logged, "level=ERROR"); n != 2 || strings.Count(logged, `reason="address in use"`) != 1 ||
		strings.Count(logged, `reason="permission denied"`) != 1 || strings.Count(logged, "is listening") != 1 {
		t.Errorf("wrong log: %s", logged)
	}
	if !strings.Contains(logged, "decoy=udp port=161") {
		t.Errorf("the log doesn't say which decoy: %s", logged)
	}
}

// A decoy that stops working is opened again, and what it lost still counts.
func TestDecoyThatStopsWorking(t *testing.T) {
	first := &fakeDecoy{dropped: 3}
	second := &fakeDecoy{dropped: 4}
	broken := errors.New("broken")
	logged := supervise(t, []any{first, second, broken},
		func(t *testing.T, s *supervisor, _ func() []time.Duration) {
			wantStatus(t, s, protocol.Listening, "", 3)
			first.broken <- broken
			synctest.Wait()
			wantStatus(t, s, protocol.Failed, "broken", 3)
			wantStatus(t, s, protocol.Failed, "broken", 3)
			pass(30 * time.Second)
			wantStatus(t, s, protocol.Listening, "", 7)
			wantStatus(t, s, protocol.Listening, "", 7)
			second.broken <- broken
			synctest.Wait()
			wantStatus(t, s, protocol.Failed, "broken", 7)
			pass(30 * time.Second)
			wantStatus(t, s, protocol.Failed, "broken", 7)
		})
	if n := strings.Count(logged, "level=ERROR"); n != 2 { // It worked in between, so it's a new problem.
		t.Errorf("%d errors in the log, want 2: %s", n, logged)
	}
}

// A decoy can have an open port and still not work. That must not look like a quiet network.
func TestDecoyInTrouble(t *testing.T) {
	d := &fakeDecoy{dropped: 2}
	logged := supervise(t, []any{d}, func(t *testing.T, s *supervisor, attempts func() []time.Duration) {
		d.trouble(&net.OpError{Op: "accept", Err: os.NewSyscallError("accept4", syscall.EMFILE)})
		wantStatus(t, s, protocol.Failed, "too many open files", 2)
		pass(time.Hour)
		wantStatus(t, s, protocol.Failed, "too many open files", 2)
		d.trouble(nil)
		wantStatus(t, s, protocol.Listening, "", 2)
		if len(attempts()) != 1 {
			t.Errorf("opened the port %d times, want once, because it stays open", len(attempts()))
		}
	})
	if strings.Count(logged, "level=ERROR") != 1 || !strings.Contains(logged, `reason="too many open files"`) ||
		strings.Count(logged, "The decoy works again") != 1 {
		t.Errorf("wrong log: %s", logged)
	}
}

func TestUnknownNumberOfLostHits(t *testing.T) {
	d := &fakeDecoy{dropped: 5}
	supervise(t, []any{d}, func(t *testing.T, s *supervisor, _ func() []time.Duration) {
		wantStatus(t, s, protocol.Listening, "", 5)
		d.dropped, d.droppedErr = 0, syscall.ENOPROTOOPT
		status, dropped, warning := s.status()
		if status.Status != protocol.Listening || dropped != 5 ||
			warning != "The number of hits lost by the udp decoy on port 161 is unknown: protocol not available" {
			t.Errorf("status = %+v, %d dropped, warning %q", status, dropped, warning)
		}
	})
}

func TestHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := slog.New(slog.DiscardHandler)
		a := &agent{cfg: config.Config{Mode: config.ModeListener, Tags: []string{"env=prod", "site=tlv"}}, started: time.Now(),
			packets: &packetMode{mode: &fakeDecoy{dropped: 10}}}
		for port, result := range []any{
			&fakeDecoy{dropped: 2}, syscall.EADDRINUSE, &fakeDecoy{dropped: 5}, &fakeDecoy{droppedErr: errors.New("no idea")},
		} {
			s := newSupervisor(config.Decoy{Type: config.TCP, Port: uint16(port + 1)}, func(uint16) (decoy.Decoy, error) {
				if err, ok := result.(error); ok {
					return nil, err
				}
				return result.(decoy.Decoy), nil
			}, decoy.MaxConns, log)
			s.open()
			a.decoys = append(a.decoys, s)
		}
		time.Sleep(90*time.Second + 900*time.Millisecond)

		got := a.heartbeat()
		want := protocol.NewHeartbeat(time.Now())
		want.ID = got.ID
		want.UptimeS = 90
		want.Mode = "listener"
		want.Tags = []string{"env=prod", "site=tlv"}
		want.DroppedHits = 17
		want.PacketMode = true
		want.Decoys = []protocol.DecoyStatus{
			{Type: "tcp", Port: 1, Status: protocol.Listening},
			{Type: "tcp", Port: 2, Status: protocol.Failed, Error: "address in use"},
			{Type: "tcp", Port: 3, Status: protocol.Listening},
			{Type: "tcp", Port: 4, Status: protocol.Listening},
		}
		want.Warnings = []string{"The number of hits lost by the tcp decoy on port 4 is unknown: no idea"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	})
}
