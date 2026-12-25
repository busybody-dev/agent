package agent

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/health"
	"github.com/busybody-dev/agent/internal/hubclient"
	"github.com/busybody-dev/agent/internal/protocol"
)

// agent is a running agent.
type agent struct {
	cfg     config.Config
	started time.Time
	decoys  []*supervisor
	packets *packetMode
	// warnings are problems that last as long as the agent runs.
	warnings []string
}

// stopTime is how long the agent gets to stop. Docker waits 10 seconds before it kills a container.
const stopTime = 8 * time.Second

// Run runs the agent until ctx is done. It returns an error if the agent can't start, or if it got stuck and has
// to be restarted. A decoy that can't open its port, or a hub that can't be reached, doesn't stop the agent.
func Run(ctx context.Context, cfg config.Config, version string, log *slog.Logger) error {
	return run(ctx, cfg, version, log, parts{
		monitor:       health.NewMonitor(),
		healthAddress: health.Address(),
		stopTime:      stopTime,
		openPackets:   openPackets,
		files:         fileLimit(syscall.Getrlimit),
	})
}

// parts are the things that tests replace.
type parts struct {
	monitor       *health.Monitor
	healthAddress string
	stopTime      time.Duration
	openPackets   func([]config.Decoy) (decoy.Decoy, error)
	files         uint64 // How many the agent can open.
}

func run(ctx context.Context, cfg config.Config, version string, log *slog.Logger, parts parts) error {
	client, err := hubclient.New(cfg, version, log)
	if err != nil {
		return err
	}
	log.Info("The agent is starting.", "version", version, "name", cfg.Name, "hub", cfg.Hub)

	a := &agent{cfg: cfg, started: time.Now(), packets: &packetMode{log: log}, warnings: cfg.Warnings}
	for _, warning := range cfg.Warnings {
		log.Warn(warning)
	}
	if socket, err := health.Listen(parts.healthAddress); err != nil {
		a.warnings = append(a.warnings, "The healthcheck command doesn't work for this agent: "+decoy.Reason(err))
		log.Error("The healthcheck command doesn't work for this agent. Everything else does. Check that no other "+
			"agent runs in the same place.", "reason", decoy.Reason(err))
	} else {
		defer func() { _ = socket.Close() }()
		go parts.monitor.Answer(socket)
	}

	conns, warning := shareFiles(parts.files, cfg.Decoys, log)
	if warning != "" {
		a.warnings = append(a.warnings, warning)
	}

	// Try every port before the first heartbeat, so that it says which decoys work.
	for _, d := range cfg.Decoys {
		s := newSupervisor(d, listeners[d.Type], conns, log)
		s.open()
		a.decoys = append(a.decoys, s)
	}
	if cfg.Mode == config.ModeAuto {
		a.packets.open(cfg.Decoys, parts.openPackets)
	}

	// Sending goes on until the decoys have stopped, so that their last hits still go out.
	serveCtx, stopServing := context.WithCancel(ctx)
	defer stopServing()
	sendCtx, stopSending := context.WithCancel(context.WithoutCancel(ctx))
	defer stopSending()
	var sending, serving sync.WaitGroup
	sending.Go(func() { client.Run(sendCtx, a.heartbeat, parts.monitor.Promise) })
	serving.Go(func() { a.packets.run(serveCtx, client.Report) })
	for _, s := range a.decoys {
		serving.Go(func() { s.run(serveCtx, client.Report) })
	}

	stuck := parts.monitor.Watch(ctx)
	log.Info("The agent is stopping.")
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		stopServing()
		serving.Wait()
		stopSending()
		sending.Wait()
	}()
	select {
	case <-stopped:
		log.Info("The agent stopped.")
	case <-time.After(parts.stopTime):
		if stuck == "" {
			stuck = "stopping"
		}
	}
	if stuck != "" {
		return fmt.Errorf("the agent got stuck and has to be restarted. Please report this bug. Stuck part: %s", stuck)
	}
	return nil
}

// heartbeat says how the agent is doing. The hub client adds what it knows itself.
func (a *agent) heartbeat() protocol.Heartbeat {
	h := protocol.NewHeartbeat(time.Now())
	h.UptimeS = int64(time.Since(a.started).Seconds())
	h.Mode = string(a.cfg.Mode)
	h.Tags = append(h.Tags, a.cfg.Tags...)
	h.Warnings = append(h.Warnings, a.warnings...)
	add := func(dropped int, warning string) {
		h.DroppedHits += dropped
		if warning != "" {
			h.Warnings = append(h.Warnings, warning)
		}
	}
	for _, s := range a.decoys {
		status, dropped, warning := s.status()
		h.Decoys = append(h.Decoys, status)
		add(dropped, warning)
	}
	on, dropped, warning := a.packets.status()
	h.PacketMode = on
	add(dropped, warning)
	return h
}
