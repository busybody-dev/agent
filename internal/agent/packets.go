package agent

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"sync"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/packet/icmp"
	"github.com/busybody-dev/agent/internal/packet/stealth"
	"github.com/busybody-dev/agent/internal/packet/syn"
	"github.com/busybody-dev/agent/internal/protocol"
)

// openPackets starts to detect every kind of packet.
func openPackets(decoys []config.Decoy) (decoy.Decoy, error) {
	ports := tcpPorts(decoys)
	return packet.Open(syn.Kind(ports), stealth.Kind(ports), icmp.Kind())
}

// tcpPorts returns the type of the decoy on each TCP port that has one. A scan of the TCP port with the same number as
// a udp decoy isn't a hit on that decoy.
func tcpPorts(decoys []config.Decoy) map[uint16]string {
	ports := map[uint16]string{}
	for _, d := range decoys {
		if d.Type != config.UDP {
			ports[d.Port] = string(d.Type)
		}
	}
	return ports
}

// packetMode knows whether packet mode is on.
type packetMode struct {
	log *slog.Logger

	mu   sync.Mutex
	mode decoy.Decoy // nil when packet mode is off.
	// problem says why packet mode doesn't work, or only partly. It's empty if it works, or isn't supposed to.
	problem string
	dropped int
}

// open turns packet mode on, if possible. Without NET_RAW it stays off, which is normal: the decoys still work.
func (p *packetMode) open(decoys []config.Decoy, open func([]config.Decoy) (decoy.Decoy, error)) {
	mode, err := open(decoys)
	switch {
	case err == nil:
		p.mode = mode
		p.log.Info("Packet mode is on.")
	case errors.Is(err, fs.ErrPermission):
		p.log.Info("Packet mode is off, because the agent doesn't have the NET_RAW capability. The decoys still " +
			"work, but SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen.")
	default:
		p.fail(err)
	}
}

func (p *packetMode) fail(err error) {
	reason := decoy.Reason(err)
	p.mu.Lock()
	p.mode, p.problem = nil, "Packet mode doesn't work, so SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen: "+reason
	p.mu.Unlock()
	p.log.Error("Packet mode doesn't work. The decoys still do, but SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen. "+
		"Restart the agent to try again.", "reason", reason)
}

// trouble remembers and logs that packet mode is on but can't read every packet, or with nil that it can again.
func (p *packetMode) trouble(err error) {
	problem, reason := "", ""
	if err != nil {
		reason = decoy.Reason(err)
		problem = "Packet mode can't read every packet, so some SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen: " + reason
	}
	p.mu.Lock()
	known := p.problem == problem
	p.problem = problem
	p.mu.Unlock()
	switch {
	case known:
	case err == nil:
		p.log.Info("Packet mode can read every packet again.")
	default:
		p.log.Error("Packet mode can't read every packet, so some SYN, FIN, NULL and Xmas scans, and ICMP echo requests, aren't seen. It keeps "+
			"trying. Check that the machine has enough memory.", "reason", reason)
	}
}

// run detects packets until ctx is done. It returns straight away if packet mode is off.
func (p *packetMode) run(ctx context.Context, report func(protocol.Hit)) {
	if p.mode == nil {
		return
	}
	if err := p.mode.Serve(ctx, report, p.trouble); err != nil {
		p.fail(err)
	}
}

// status returns what a heartbeat says about packet mode. The warning is empty if there is none.
func (p *packetMode) status() (on bool, dropped int, warning string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == nil {
		return false, p.dropped, p.problem
	}
	n, err := p.mode.Dropped()
	if err != nil {
		return true, p.dropped, "The number of hits lost by packet mode is unknown: " + decoy.Reason(err)
	}
	p.dropped = n
	return true, n, p.problem
}
