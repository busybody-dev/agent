package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/busybody-dev/agent/internal/agent"
	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/health"
)

// Run runs the agent until it's told to stop, or checks a running one with "healthcheck". It returns the exit
// code. args leaves out the program's name. Messages go to out.
func Run(args, environ []string, version string, out io.Writer) int {
	var err error
	switch {
	case len(args) == 0:
		err = run(environ, version, out)
	case len(args) == 1 && args[0] == "healthcheck":
		err = health.Check(health.Address())
	default:
		err = errors.New("the only argument that busybody-agent takes is healthcheck. Use " + config.DefaultPath +
			" or environment variables for its settings")
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "Error: %s\n", err)
		return 1
	}
	return 0
}

func run(environ []string, version string, out io.Writer) error {
	cfg, err := config.Load(config.DefaultPath, environ, os.Hostname)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return agent.Run(ctx, cfg, version, slog.New(slog.NewTextHandler(out, nil)))
}
