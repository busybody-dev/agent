package syn

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

// header returns the start of a TCP header.
func header(from, to uint16, flags byte, window uint16) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, from)
	binary.BigEndian.PutUint16(h[2:], to)
	h[12], h[flagsAt] = 5<<4, flags
	binary.BigEndian.PutUint16(h[14:], window)
	return h
}

func handle(p packet.Packet) []protocol.Hit {
	var hits []protocol.Hit
	h := Kind(map[uint16]string{22: "ssh"}).Start(func(hit protocol.Hit) { hits = append(hits, hit) })
	h.Handle(p)
	h.Stop()
	return hits
}

// A hit must look exactly like the example in the docs.
func TestMatchesDocs(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n### SYN scans\n")
	_, rest, _ := strings.Cut(section, "```json\n")
	example, _, _ := strings.Cut(rest, "```")
	var want, got map[string]any
	if err := json.Unmarshal([]byte(example), &want); err != nil {
		t.Fatal(err)
	}
	hits := handle(packet.Packet{
		Time: time.Date(2026, 11, 25, 0, 5, 3, 402_000_000, time.UTC), Source: netip.MustParseAddr("192.0.2.14"),
		Dest: netip.MustParseAddr("192.0.2.40"), TTL: 64, Header: header(43210, 3389, flagSYN, 64240),
	})
	if len(hits) != 1 {
		t.Fatalf("%d hits, want 1", len(hits))
	}
	hits[0].ID, hits[0].Agent = want["id"].(string), "fake-db-01"
	data, err := json.Marshal(hits[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestDecoyPort(t *testing.T) {
	p := packet.Packet{Source: netip.MustParseAddr("2001:db8::1"), Dest: netip.MustParseAddr("2001:db8::2"), Header: header(1, 22, flagSYN, 0)}
	hit := handle(p)[0]
	if want := (protocol.Decoy{Type: "ssh", Port: 22}); hit.Decoy == nil || *hit.Decoy != want {
		t.Errorf("decoy = %+v, want %+v", hit.Decoy, want)
	}
	p.Header = header(22, 23, flagSYN, 0)
	if hit := handle(p)[0]; hit.Decoy != nil {
		t.Errorf("decoy = %+v, but port 23 has none", hit.Decoy)
	}
}

func TestHeaderCutShort(t *testing.T) {
	whole := header(1, 2, flagSYN, 3)
	for n := range len(whole) + 1 {
		if got, want := len(handle(packet.Packet{Header: whole[:n]})), n >= needed; (got == 1) != want {
			t.Errorf("%d bytes: %d hits, want one: %v", n, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	const fin, rst, psh, urg, ece, cwr = 0x01, 0x04, 0x08, 0x20, 0x40, 0x80
	kind := Kind(nil)
	if kind.IPv4.Network != "ip4:6" || kind.IPv6.Network != "ip6:6" {
		t.Errorf("networks %s and %s", kind.IPv4.Network, kind.IPv6.Network)
	}
	for flags, want := range map[byte]bool{
		flagSYN:                       true,
		flagSYN | ece | cwr:           true, // A client that supports ECN.
		flagSYN | fin | psh | urg:     true, // nmap tries odd ones.
		flagSYN | flagACK:             false,
		flagACK:                       false,
		flagACK | psh:                 false,
		fin | flagACK:                 false,
		rst:                           false,
		rst | flagACK:                 false,
		0:                             false,
		fin | psh | urg:               false,
		flagSYN | flagACK | ece | psh: false,
		0xff:                          false,
		0xff &^ flagACK:               true,
	} {
		for _, m := range []packet.Match{kind.IPv4, kind.IPv6} {
			if got := header(1, 2, flags, 3)[m.Offset]&m.Mask == m.Value; got != want {
				t.Errorf("flags %#x: %v, want %v", flags, got, want)
			}
		}
	}
}

func FuzzHandle(f *testing.F) {
	f.Add(header(1, 2, flagSYN, 3))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, hit := range handle(packet.Packet{Header: data}) {
			if !hit.Source.Claimed || hit.Via != protocol.Packet || hit.Dest.Proto != "tcp" {
				t.Errorf("wrong hit: %+v", hit)
			}
		}
	})
}
