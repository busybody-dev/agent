package agent

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/hubclient"
	"github.com/busybody-dev/agent/internal/protocol"
)

// agent is a running agent.
type agent struct {
	cfg     config.Config
	started time.Time
	decoys  []*supervisor
}

// Run runs the agent until ctx is done. It returns an error only if the agent can't start. A decoy that can't
// open its port, or a hub that can't be reached, doesn't stop the agent.
func Run(ctx context.Context, cfg config.Config, version string, log *slog.Logger) error {
	client, err := hubclient.New(cfg, version, log)
	if err != nil {
		return err
	}
	log.Info("The agent is starting.", "version", version, "name", cfg.Name, "hub", cfg.Hub)

	// Try every port before the first heartbeat, so that it says which decoys work.
	a := &agent{cfg: cfg, started: time.Now()}
	for _, d := range cfg.Decoys {
		s := newSupervisor(d, listeners[d.Type], log)
		s.open()
		a.decoys = append(a.decoys, s)
	}

	// Sending goes on until the decoys have stopped, so that their last hits still go out.
	sendCtx, stopSending := context.WithCancel(context.WithoutCancel(ctx))
	defer stopSending()
	var sending, serving sync.WaitGroup
	sending.Go(func() { client.Run(sendCtx, a.heartbeat) })
	for _, s := range a.decoys {
		serving.Go(func() { s.run(ctx, client.Report) })
	}

	<-ctx.Done()
	log.Info("The agent is stopping.")
	serving.Wait()
	stopSending()
	sending.Wait()
	log.Info("The agent stopped.")
	return nil
}

// heartbeat says how the agent is doing. The hub client adds what it knows itself.
func (a *agent) heartbeat() protocol.Heartbeat {
	h := protocol.NewHeartbeat(time.Now())
	h.UptimeS = int64(time.Since(a.started).Seconds())
	h.Mode = string(a.cfg.Mode)
	h.Tags = append(h.Tags, a.cfg.Tags...)
	for _, s := range a.decoys {
		status, dropped, warning := s.status()
		h.Decoys = append(h.Decoys, status)
		h.DroppedHits += dropped
		if warning != "" {
			h.Warnings = append(h.Warnings, warning)
		}
	}
	return h
}
