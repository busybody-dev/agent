package agent

import (
	"fmt"
	"log/slog"
	"math"
	"syscall"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
)

// Every open connection is a file to the operating system, which limits how many the agent can open. These are kept free
// for the agent, so that an attack can't use up all of them. Hits couldn't reach the hub then.
const (
	// ownFiles is for the connections to the hub, packet mode and everything else that isn't a decoy. It needs about 25.
	ownFiles = 64
	// decoyFiles is for the port of each decoy, and for one connection over its limit, to report and close.
	decoyFiles = 2
)

// fileLimit returns how many files the agent can open. If the operating system can't say, it's probably enough.
func fileLimit(get func(resource int, limit *syscall.Rlimit) error) uint64 {
	var limit syscall.Rlimit
	if err := get(syscall.RLIMIT_NOFILE, &limit); err != nil {
		return math.MaxUint64
	}
	return limit.Cur
}

// shareFiles divides the files that the agent doesn't keep free among the decoys that have connections. It returns how
// many connections each can have open at once, and a warning if there are too few files.
func shareFiles(files uint64, decoys []config.Decoy, log *slog.Logger) (conns int, warning string) {
	sharing := len(tcpPorts(decoys))
	if sharing == 0 {
		return decoy.MaxConns, ""
	}
	free := int(min(files, math.MaxInt32)) - ownFiles - decoyFiles*len(decoys)
	conns = min(max(free/sharing, 1), decoy.MaxConns)
	switch {
	case free < sharing:
		warning = fmt.Sprintf("The agent can open only %d files, which is too few. Each decoy keeps only 1 connection open "+
			"at a time, and during an attack hits may not reach the hub.", files)
		log.Error(warning + " Raise the limit on open files, in Docker with --ulimit nofile=65536.")
	case conns < decoy.MaxConns:
		log.Info("The limit on open files is low, so each decoy keeps fewer connections open at once. Any more are still "+
			"reported, then closed straight away.", "files", files, "connections", conns)
	}
	return conns, warning
}
