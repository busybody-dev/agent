package stealth

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

const xmas = packet.FIN | packet.PSH | packet.URG

// header returns the start of a TCP header.
func header(from, to uint16, flags byte, window uint16) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, from)
	binary.BigEndian.PutUint16(h[2:], to)
	h[12], h[packet.FlagsAt] = 5<<4, flags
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
	_, section, _ := strings.Cut(string(doc), "\n### FIN, NULL and Xmas scans\n")
	section, _, _ = strings.Cut(section, "\n### ")
	_, rest, _ := strings.Cut(section, "```json\n")
	example, text, _ := strings.Cut(rest, "```")
	var want, got map[string]any
	if err := json.Unmarshal([]byte(example), &want); err != nil {
		t.Fatal(err)
	}
	hits := handle(packet.Packet{
		Time: time.Date(2026, 11, 25, 0, 5, 9, 655_000_000, time.UTC), Source: netip.MustParseAddr("192.0.2.14"),
		Dest: netip.MustParseAddr("192.0.2.40"), TTL: 52, Header: header(43211, 3389, xmas, 1024),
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

	var all []string
	for _, f := range names {
		all = append(all, "`"+f.name+"`")
	}
	last := len(all) - 1
	if list := strings.Join(all[:last], ", ") + " and " + all[last]; !strings.Contains(text, "in the packet: "+list+".") {
		t.Errorf("the docs don't list the flags as %s", list)
	}
}

func TestFlags(t *testing.T) {
	for flags, want := range map[byte][]string{
		packet.FIN:                     {"fin"},
		0:                              {},
		xmas:                           {"fin", "psh", "urg"},
		packet.PSH:                     {"psh"},
		packet.URG:                     {"urg"},
		packet.ECE | packet.CWR:        {"ece", "cwr"},
		xmas | packet.ECE | packet.CWR: {"fin", "psh", "urg", "ece", "cwr"},
	} {
		hits := handle(packet.Packet{Header: header(1, 22, flags, 3)})
		if len(hits) != 1 || hits[0].Decoy == nil || hits[0].Decoy.Type != "ssh" {
			t.Fatalf("flags %#x: hits %+v, want one on the ssh decoy", flags, hits)
		}
		// An empty list must not be sent as null.
		if got := hits[0].Detail.(protocol.Stealth).Flags; got == nil || !slices.Equal(got, want) {
			t.Errorf("flags %#x: %#v, want %q", flags, got, want)
		}
	}
}

func TestHeaderCutShort(t *testing.T) {
	if hits := handle(packet.Packet{Header: header(1, 2, xmas, 3)[:15]}); len(hits) != 0 {
		t.Errorf("%d hits, want 0", len(hits))
	}
}

// Anything that a real connection can send must be left alone, whatever other flags it has.
func TestMatch(t *testing.T) {
	kind := Kind(nil)
	if kind.IPv4.Network != "ip4:6" || kind.IPv6.Network != "ip6:6" {
		t.Errorf("networks %s and %s", kind.IPv4.Network, kind.IPv6.Network)
	}
	for flags := range 256 {
		want := flags&packet.SYN == 0 && flags&packet.ACK == 0 && flags&packet.RST == 0
		for _, m := range []packet.Match{kind.IPv4, kind.IPv6} {
			if got := header(1, 2, byte(flags), 3)[m.Offset]&m.Mask == m.Value; got != want {
				t.Errorf("flags %#x: %v, want %v", flags, got, want)
			}
		}
	}
}

func FuzzHandle(f *testing.F) {
	f.Add(header(1, 2, xmas, 3))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, hit := range handle(packet.Packet{Header: data}) {
			if !hit.Source.Claimed || hit.Via != protocol.Packet || hit.Dest.Proto != "tcp" || hit.Detail.(protocol.Stealth).Flags == nil {
				t.Errorf("wrong hit: %+v", hit)
			}
		}
	})
}
