package agent

import (
	"bytes"
	"context"
	"log/slog"
	"math"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

func TestFileLimit(t *testing.T) {
	get := func(resource int, limit *syscall.Rlimit) error {
		if resource != syscall.RLIMIT_NOFILE {
			t.Errorf("asked for resource %d, want the open files", resource)
		}
		limit.Cur, limit.Max = 1000, 2000
		return nil
	}
	if got := fileLimit(get); got != 1000 {
		t.Errorf("limit = %d, want the one that counts, 1000", got)
	}
	if got := fileLimit(func(int, *syscall.Rlimit) error { return syscall.EPERM }); got != math.MaxUint64 {
		t.Errorf("limit = %d when it's unknown, want no limit", got)
	}
	var real syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &real); err != nil {
		t.Fatal(err)
	}
	if got := fileLimit(syscall.Getrlimit); got != real.Cur {
		t.Errorf("limit = %d, want %d", got, real.Cur)
	}
}

func TestShareFiles(t *testing.T) {
	one := []config.Decoy{{Type: config.TCP, Port: 1}}
	udp := []config.Decoy{{Type: config.UDP, Port: 1}}
	// The udp decoy has a port, but no connections.
	four := []config.Decoy{{Type: config.TCP, Port: 1}, {Type: config.SSH, Port: 2}, {Type: config.HTTP, Port: 3}, {Type: config.UDP, Port: 3}}
	many := make([]config.Decoy, 1000)
	for i := range many {
		many[i] = config.Decoy{Type: config.TCP, Port: uint16(i + 1)}
	}
	const (
		quiet = ""
		low   = "The limit on open files is low"
		few   = "which is too few"
	)
	for name, tt := range map[string]struct {
		files  uint64
		decoys []config.Decoy
		conns  int
		log    string
	}{
		"no limit":                {math.MaxUint64, four, 256, quiet},
		"just enough":             {64 + 8 + 3*256, four, 256, quiet},
		"one too few":             {64 + 8 + 3*256 - 1, four, 255, low},
		"1024":                    {1024, four, 317, quiet},
		"one for each":            {64 + 8 + 3, four, 1, low},
		"less than one for each":  {64 + 8 + 2, four, 1, few},
		"less than the agent has": {40, four, 1, few},
		"none":                    {0, four, 1, few},
		"one decoy":               {64 + 2 + 10, one, 10, low},
		"only udp":                {40, udp, 256, quiet},
		"no decoys":               {40, nil, 256, quiet},
		"many decoys":             {1024, many, 1, few},
		"many decoys, more files": {64 + 2000 + 10000, many, 10, low},
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			conns, warning := shareFiles(tt.files, tt.decoys, slog.New(slog.NewTextHandler(&logged, nil)))
			if want := min(tt.conns, decoy.MaxConns); conns != want {
				t.Errorf("%d connections each, want %d", conns, want)
			}
			if got := logged.String(); !strings.Contains(got, tt.log) || (got == "") != (tt.log == quiet) {
				t.Errorf("log = %q, want %q", got, tt.log)
			}
			if (warning != "") != (tt.log == few) || !strings.Contains(logged.String(), warning) {
				t.Errorf("warning = %q", warning)
			}
		})
	}
}

// The heartbeats must say so, because an agent that can't report an attack looks like a quiet network.
func TestWarnsAboutTooFewFiles(t *testing.T) {
	cfg := config.Config{Decoys: []config.Decoy{{Type: config.TCP, Port: freePort(t)}}}
	for files, want := range map[uint64]string{40: "The agent can open only 40 files", 1000: ""} {
		warnings := strings.Join(firstHeartbeatWith(t, cfg, files).Warnings, "\n")
		if !strings.Contains(warnings, want) || (warnings == "") != (want == "") {
			t.Errorf("%d files: warnings = %q, want %q", files, warnings, want)
		}
	}
}

// Every type that has connections must get the limit, also when its port is opened again.
func TestDecoysGetTheirLimit(t *testing.T) {
	for _, typ := range []config.DecoyType{config.SSH, config.TCP, config.HTTP} {
		t.Run(string(typ), func(t *testing.T) {
			port := freePort(t)
			s := newSupervisor(config.Decoy{Type: typ, Port: port}, listeners[typ], 2, slog.New(slog.DiscardHandler))
			s.open()
			ctx, cancel := context.WithCancel(t.Context())
			hits := make(chan protocol.Hit, 10)
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.run(ctx, func(h protocol.Hit) { hits <- h })
			}()
			for range 3 {
				conn, err := net.Dial("tcp", local(port))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
			}
			// Only the one over the limit is closed and reported before the others are open for two seconds.
			select {
			case h := <-hits:
				if c, ok := h.Detail.(protocol.Capture); !ok || c.Partial || *c.DurationMS > 1000 {
					t.Errorf("wrong hit for the connection over the limit: %+v", h)
				}
			case <-time.After(1500 * time.Millisecond):
				t.Error("the third connection wasn't closed")
			}
			select {
			case h := <-hits:
				t.Errorf("another connection was closed too: %+v", h)
			case <-time.After(200 * time.Millisecond):
			}
			cancel()
			<-done
		})
	}
}
