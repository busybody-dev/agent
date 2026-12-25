package syn

import (
	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

// Kind returns the kind of packet that this package detects. decoys has the type of the decoy on each TCP port
// that has one.
func Kind(decoys map[uint16]string) packet.Kind {
	// The first packet of a connection has SYN and not ACK. The answer has both.
	match := packet.Match{Offset: packet.FlagsAt, Mask: packet.SYN | packet.ACK, Value: packet.SYN}
	ipv4, ipv6 := match, match
	ipv4.Network, ipv6.Network = "ip4:6", "ip6:6"
	return packet.Kind{IPv4: ipv4, IPv6: ipv6, Start: func(report func(protocol.Hit)) packet.Handler {
		return handler{decoys: decoys, report: report}
	}}
}

type handler struct {
	decoys map[uint16]string
	report func(protocol.Hit)
}

// Handle implements packet.Handler. It reports every SYN as its own hit.
func (h handler) Handle(p packet.Packet) {
	hit, window, ok := packet.TCPHit(p, h.decoys)
	if !ok {
		return
	}
	hit.Detail = protocol.SYN{TTL: p.TTL, Window: window}
	h.report(hit)
}

// Stop implements packet.Handler.
func (handler) Stop() {}
