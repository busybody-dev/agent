package packet

import (
	"encoding/binary"

	"github.com/busybody-dev/agent/internal/protocol"
)

// The flags in a TCP header, and the byte they're in.
const (
	FlagsAt = 13

	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
	URG = 0x20
	ECE = 0x40
	CWR = 0x80
)

// tcpNeeded is how much of a TCP header is read: up to the window size.
const tcpNeeded = 16

// TCPHit starts the hit for a TCP packet that isn't part of a connection. The caller adds the detail, for which it also
// gets the window size. decoys has the type of the decoy on each TCP port that has one. It returns false if the header
// is cut short.
func TCPHit(p Packet, decoys map[uint16]string) (hit protocol.Hit, window uint16, ok bool) {
	if len(p.Header) < tcpNeeded {
		return protocol.Hit{}, 0, false
	}
	from, to := binary.BigEndian.Uint16(p.Header), binary.BigEndian.Uint16(p.Header[2:])
	hit = protocol.NewHit(p.Time)
	hit.Via = protocol.Packet
	if typ, ok := decoys[to]; ok {
		hit.Decoy = &protocol.Decoy{Type: typ, Port: to}
	}
	// Nothing proves the address, so anyone can fake it.
	hit.Source = protocol.Source{IP: p.Source, Port: from, Claimed: true}
	hit.Dest = protocol.Dest{IP: p.Dest, Port: to, Proto: protocol.TCP}
	return hit, binary.BigEndian.Uint16(p.Header[14:]), true
}
