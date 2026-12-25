package packet

import (
	"net/netip"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/protocol"
)

// From port 0x0102 to port 22, with a window of 0x0304.
var tcpHeader = []byte{1, 2, 0, 22, 0, 0, 0, 0, 0, 0, 0, 0, 5 << 4, SYN, 3, 4, 0, 0, 0, 0}

func TestTCPHit(t *testing.T) {
	p := Packet{Time: time.Now(), Source: netip.MustParseAddr("2001:db8::1"), Dest: netip.MustParseAddr("2001:db8::2"), Header: tcpHeader}
	for decoyPort, want := range map[uint16]*protocol.Decoy{22: {Type: "ssh", Port: 22}, 0x0102: nil} {
		hit, window, ok := TCPHit(p, map[uint16]string{decoyPort: "ssh"})
		if !ok || window != 0x0304 || hit.Via != protocol.Packet || !hit.Time.Equal(p.Time.Truncate(time.Millisecond)) ||
			hit.Source != (protocol.Source{IP: p.Source, Port: 0x0102, Claimed: true}) ||
			hit.Dest != (protocol.Dest{IP: p.Dest, Port: 22, Proto: "tcp"}) {
			t.Errorf("wrong hit: %+v, window %d, %v", hit, window, ok)
		}
		if (hit.Decoy == nil) != (want == nil) || want != nil && *hit.Decoy != *want {
			t.Errorf("with a decoy on port %d: decoy = %+v, want %+v", decoyPort, hit.Decoy, want)
		}
	}
}

func TestTCPHeaderCutShort(t *testing.T) {
	for n := range len(tcpHeader) + 1 {
		if _, _, ok := TCPHit(Packet{Header: tcpHeader[:n]}, nil); ok != (n >= tcpNeeded) {
			t.Errorf("%d bytes: %v", n, ok)
		}
	}
}
