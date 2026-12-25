package syn

import (
	"encoding/binary"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

// The flags in a TCP header. The first packet of a connection has SYN and not ACK. The answer has both.
const (
	flagsAt = 13
	flagSYN = 0x02
	flagACK = 0x10
	// needed is how much of the header is read: up to the window size.
	needed = 16
)

// Kind returns the kind of packet that this package detects. decoys has the type of the decoy on each TCP port
// that has one.
func Kind(decoys map[uint16]string) packet.Kind {
	match := packet.Match{Offset: flagsAt, Mask: flagSYN | flagACK, Value: flagSYN}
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
	if len(p.Header) < needed {
		return
	}
	from, to := binary.BigEndian.Uint16(p.Header), binary.BigEndian.Uint16(p.Header[2:])
	hit := protocol.NewHit(p.Time)
	hit.Via = protocol.Packet
	if typ, ok := h.decoys[to]; ok {
		hit.Decoy = &protocol.Decoy{Type: typ, Port: to}
	}
	// Nothing proves the address yet, so anyone can fake it.
	hit.Source = protocol.Source{IP: p.Source, Port: from, Claimed: true}
	hit.Dest = protocol.Dest{IP: p.Dest, Port: to, Proto: protocol.TCP}
	hit.Detail = protocol.SYN{TTL: p.TTL, Window: binary.BigEndian.Uint16(p.Header[14:])}
	h.report(hit)
}

// Stop implements packet.Handler.
func (handler) Stop() {}
