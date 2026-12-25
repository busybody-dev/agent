package icmp

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

var agent = netip.MustParseAddr("192.0.2.40")

func echo(from netip.Addr, ttl uint8) packet.Packet {
	return packet.Packet{Time: time.Now(), Source: from, Dest: agent, TTL: ttl}
}

// got is what a hit says, and when it was reported.
type got struct {
	reported, first time.Duration
	from            string
	count           int
	ttl             uint8
}

// run gives a handler to test, on a fake clock, and returns what it reported until it was stopped.
func run(t *testing.T, test func(h packet.Handler)) []got {
	t.Helper()
	var all []got
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		h := Kind().Start(func(hit protocol.Hit) {
			detail := hit.Detail.(protocol.Echo)
			all = append(all, got{time.Since(begin), hit.Time.Sub(begin.UTC().Truncate(time.Millisecond)), hit.Source.IP.String(), detail.Count, detail.TTL})
		})
		test(h)
		h.Stop()
		before := len(all)
		time.Sleep(time.Hour)
		if len(all) != before {
			t.Error("it still reports after Stop")
		}
	})
	return all
}

func want(t *testing.T, all []got, want ...got) {
	t.Helper()
	if !reflect.DeepEqual(all, want) {
		t.Errorf("got  %v\nwant %v", all, want)
	}
}

// A hit must look exactly like the example in the docs.
func TestMatchesDocs(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n### ICMP\n")
	_, rest, _ := strings.Cut(section, "```json\n")
	example, _, _ := strings.Cut(rest, "```")
	var want, got map[string]any
	if err := json.Unmarshal([]byte(example), &want); err != nil {
		t.Fatal(err)
	}
	h := Kind().Start(func(hit protocol.Hit) {
		hit.ID, hit.Agent = want["id"].(string), "fake-db-01"
		data, err := json.Marshal(hit)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
	})
	p := echo(netip.MustParseAddr("192.0.2.14"), 64)
	p.Time = time.Date(2026, 11, 25, 0, 4, 58, 117_000_000, time.UTC)
	h.Handle(p)
	h.Stop()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestCounting(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	const s, m = time.Second, time.Minute
	all := run(t, func(h packet.Handler) {
		h.Handle(echo(a, 64)) // Reported at once.
		time.Sleep(10 * s)
		h.Handle(echo(a, 63)) // Counted, with its own time and TTL.
		h.Handle(echo(b, 255))
		time.Sleep(10 * s)
		h.Handle(echo(a, 62))
		time.Sleep(50 * s) // 1:10. The two were reported at 1:00.
		h.Handle(echo(a, 61))
		time.Sleep(3 * m) // Reported at 2:00. Nothing came in the minute after, so the source was forgotten.
		h.Handle(echo(a, 60))
		time.Sleep(5 * s)
		h.Handle(echo(a, 59)) // Reported when it stops.
	})
	want(t, all,
		got{0, 0, "192.0.2.1", 1, 64},
		got{10 * s, 10 * s, "2001:db8::1", 1, 255},
		got{1 * m, 10 * s, "192.0.2.1", 2, 63},
		got{2 * m, 70 * s, "192.0.2.1", 1, 61},
		got{250 * s, 250 * s, "192.0.2.1", 1, 60},
		got{255 * s, 255 * s, "192.0.2.1", 1, 59},
	)
}

// Hits have one destination, so each address of the machine is counted by itself.
func TestTwoDestinations(t *testing.T) {
	want(t, run(t, func(h packet.Handler) {
		p := echo(agent, 64)
		h.Handle(p)
		p.Dest = netip.MustParseAddr("192.0.2.41")
		h.Handle(p)
		time.Sleep(time.Second)
	}), got{0, 0, "192.0.2.40", 1, 64}, got{0, 0, "192.0.2.40", 1, 64})
}

// Every hit needs its own ID, or the hub takes the second for the first.
func TestIDs(t *testing.T) {
	seen := map[string]bool{}
	synctest.Test(t, func(t *testing.T) {
		h := Kind().Start(func(hit protocol.Hit) { seen[hit.ID] = true })
		for range 4 {
			h.Handle(echo(agent, 64))
			time.Sleep(50 * time.Second)
		}
		h.Stop()
	})
	if len(seen) != 4 {
		t.Errorf("%d different IDs, want 4", len(seen))
	}
}

func remembered(h packet.Handler) int {
	h.(*handler).mu.Lock()
	defer h.(*handler).mu.Unlock()
	return len(h.(*handler).sources)
}

// Someone can fake any number of sources. That must not use up the memory, and every request still counts.
func TestManySources(t *testing.T) {
	const count = maxSources + 500
	total := 0
	for _, g := range run(t, func(h packet.Handler) {
		for round := range 2 {
			for i := range uint32(count) {
				h.Handle(echo(netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, 0x0a000000+i))), 64))
			}
			if n := remembered(h); n != maxSources {
				t.Errorf("round %d: %d sources in memory, want %d", round, n, maxSources)
			}
		}
		time.Sleep(3 * time.Minute)
		if n := remembered(h); n != 0 {
			t.Errorf("%d sources in memory after a quiet time, want 0", n)
		}
	}) {
		total += g.count
	}
	if total != 2*count {
		t.Errorf("%d requests reported, want %d", total, 2*count)
	}
}

// The timer of a source can go off just as the handler stops.
func TestExpiredAfterStop(t *testing.T) {
	h := Kind().Start(func(protocol.Hit) { t.Error("reported a source that's gone") }).(*handler)
	h.expire(pair{agent, agent})
}
