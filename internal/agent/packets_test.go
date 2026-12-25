package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/health"
	"github.com/busybody-dev/agent/internal/protocol"
)

func wantPackets(t *testing.T, p *packetMode, on bool, dropped int, warning string) {
	t.Helper()
	gotOn, gotDropped, gotWarning := p.status()
	if gotOn != on || gotDropped != dropped || gotWarning != warning {
		t.Errorf("status = %v, %d dropped, warning %q; want %v, %d, %q", gotOn, gotDropped, gotWarning, on, dropped, warning)
	}
}

func TestPacketModeOff(t *testing.T) {
	for name, tt := range map[string]struct {
		err     error
		warning string
		log     string
	}{
		// Restricted Kubernetes namespaces have no NET_RAW. That's normal, so it's not a warning.
		"no NET_RAW": {os.NewSyscallError("socket", syscall.EPERM), "", "level=INFO"},
		"forbidden":  {os.NewSyscallError("socket", syscall.EACCES), "", "level=INFO"},
		"broken": {&net.OpError{Op: "listen", Err: os.NewSyscallError("socket", syscall.EPROTONOSUPPORT)},
			"Packet mode doesn't work, so SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen: protocol not supported", "level=ERROR"},
	} {
		var logged bytes.Buffer
		p := &packetMode{log: slog.New(slog.NewTextHandler(&logged, nil))}
		p.open(nil, func([]config.Decoy) (decoy.Decoy, error) { return nil, tt.err })
		p.run(t.Context(), nil) // It returns, although the agent goes on.
		wantPackets(t, p, false, 0, tt.warning)
		if n := strings.Count(logged.String(), "level="); n != 1 || !strings.Contains(logged.String(), tt.log) {
			t.Errorf("%s: the log says %s", name, logged.String())
		}
	}
}

func TestPacketModeThatStopsWorking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &fakeDecoy{broken: make(chan error, 1), dropped: 3}
		p := &packetMode{log: slog.New(slog.DiscardHandler)}
		p.open(nil, func([]config.Decoy) (decoy.Decoy, error) { return d, nil })
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.run(t.Context(), func(protocol.Hit) {})
		}()
		synctest.Wait()
		wantPackets(t, p, true, 3, "")
		d.dropped, d.droppedErr = 0, errors.New("no idea")
		wantPackets(t, p, true, 3, "The number of hits lost by packet mode is unknown: no idea")
		d.broken <- net.ErrClosed
		<-done
		wantPackets(t, p, false, 3, "Packet mode doesn't work, so SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen: "+net.ErrClosed.Error())
	})
}

// Packet mode can be on and still miss packets. The heartbeats must say so.
func TestPacketModeInTrouble(t *testing.T) {
	var logged bytes.Buffer
	d := &fakeDecoy{dropped: 3}
	p := &packetMode{log: slog.New(slog.NewTextHandler(&logged, nil)), mode: d}
	const warning = "Packet mode can't read every packet, so some SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen: "
	p.trouble(syscall.ENOMEM)
	p.trouble(errors.Join(syscall.ENOMEM, syscall.ENOMEM)) // Another source has the same problem.
	wantPackets(t, p, true, 3, warning+"cannot allocate memory")
	p.trouble(syscall.ENOBUFS)
	wantPackets(t, p, true, 3, warning+"no buffer space available")
	p.trouble(nil)
	wantPackets(t, p, true, 3, "")
	if n := strings.Count(logged.String(), "level=ERROR"); n != 2 || strings.Count(logged.String(), "every packet again") != 1 {
		t.Errorf("wrong log: %s", logged.String())
	}
}

func TestPacketModeStops(t *testing.T) {
	d := &fakeDecoy{}
	p := &packetMode{log: slog.New(slog.DiscardHandler)}
	p.open(nil, func([]config.Decoy) (decoy.Decoy, error) { return d, nil })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p.run(ctx, func(protocol.Hit) {})
	wantPackets(t, p, true, 0, "")
}

func TestTCPPorts(t *testing.T) {
	got := tcpPorts([]config.Decoy{{Type: config.SSH, Port: 22}, {Type: config.UDP, Port: 161}, {Type: config.TCP, Port: 53},
		{Type: config.UDP, Port: 53}, {Type: config.HTTP, Port: 8080}})
	if want := map[uint16]string{22: "ssh", 53: "tcp", 8080: "http"}; !maps.Equal(got, want) {
		t.Errorf("ports = %v, want %v", got, want)
	}
}

// The real thing, with and without NET_RAW. The pipeline says which one it expects.
func TestPacketModeInHeartbeats(t *testing.T) {
	canUseIt := false
	if s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP); err == nil {
		_ = syscall.Close(s)
		canUseIt = true
	}
	if want := os.Getenv("NET_RAW"); want != "" && (want == "yes") != canUseIt {
		t.Fatalf("NET_RAW is %q, but raw sockets work: %v", want, canUseIt)
	}
	for mode, on := range map[config.Mode]bool{config.ModeAuto: canUseIt, config.ModeListener: false} {
		beat := firstHeartbeat(t, config.Config{Mode: mode, Decoys: []config.Decoy{
			{Type: config.TCP, Port: freePort(t)}, {Type: config.UDP, Port: freePort(t)}}})
		if beat.Mode != string(mode) || beat.PacketMode != on || len(beat.Warnings) != 0 || len(beat.Decoys) != 2 {
			t.Errorf("mode %s: heartbeat = %+v, want packet mode %v", mode, beat, on)
		}
	}
}

// What packet mode sees goes to the hub, and stopping the agent stops packet mode.
func TestPacketHitsReachTheHub(t *testing.T) {
	bodies := make(chan string, 10)
	hub := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- string(body)
	}))
	defer hub.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	open := func([]config.Decoy) (decoy.Decoy, error) { return &fakeDecoy{}, nil }
	cfg := config.Config{Token: config.NewSecret(token), Hub: hub.URL, Mode: config.ModeAuto}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, "", slog.New(slog.DiscardHandler), parts{health.NewMonitor(), place(t), stopTime, open, 20000})
	}()
	timeout := time.After(10 * time.Second)
	for found := false; !found; {
		select {
		case body := <-bodies:
			found = strings.Contains(body, "from the decoy")
		case <-timeout:
			t.Fatal("the hit didn't arrive")
		}
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
