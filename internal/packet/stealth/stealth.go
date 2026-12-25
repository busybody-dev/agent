package stealth

import (
	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

// names are the flags that a packet of this kind can have, in the order of their bits.
var names = []struct {
	bit  byte
	name string
}{{packet.FIN, "fin"}, {packet.PSH, "psh"}, {packet.URG, "urg"}, {packet.ECE, "ece"}, {packet.CWR, "cwr"}}

// Kind returns the kind of packet that this package detects. decoys has the type of the decoy on each TCP port
// that has one.
func Kind(decoys map[uint16]string) packet.Kind {
	// Every packet of a real connection has at least one of these flags, even the last one: that has FIN and ACK.
	match := packet.Match{Offset: packet.FlagsAt, Mask: packet.SYN | packet.ACK | packet.RST, Value: 0}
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

// Handle implements packet.Handler. It reports every packet as its own hit, with its flags. Which scan that is, is for
// the hub to say.
func (h handler) Handle(p packet.Packet) {
	hit, window, ok := packet.TCPHit(p, h.decoys)
	if !ok {
		return
	}
	flags := []string{} // Not nil, because that would be sent as null.
	for _, f := range names {
		if p.Header[packet.FlagsAt]&f.bit != 0 {
			flags = append(flags, f.name)
		}
	}
	hit.Detail = protocol.Stealth{Flags: flags, TTL: p.TTL, Window: window}
	h.report(hit)
}

// Stop implements packet.Handler.
func (handler) Stop() {}
