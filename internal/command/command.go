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
)

// Run runs the agent until it's told to stop, and returns the exit code. args leaves out the program's name.
// Messages go to out.
func Run(args, environ []string, version string, out io.Writer) int {
	if err := run(args, environ, version, out); err != nil {
		_, _ = fmt.Fprintf(out, "The agent didn't start: %s\n", err)
		return 1
	}
	return 0
}

func run(args, environ []string, version string, out io.Writer) error {
	if len(args) > 0 {
		return errors.New("busybody-agent takes no arguments. Use " + config.DefaultPath +
			" or environment variables for its settings")
	}
	cfg, err := config.Load(config.DefaultPath, environ, os.Hostname)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return agent.Run(ctx, cfg, version, slog.New(slog.NewTextHandler(out, nil)))
}
