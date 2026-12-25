package icmp

import (
	"net/netip"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/protocol"
)

const (
	// The type of an echo request, in the first byte of the header.
	echoIPv4 = 8
	echoIPv6 = 128
	// every is how often a source that keeps sending is reported.
	every = time.Minute
	// maxSources is how many sources are counted at once. Addresses can be faked, so there can be any number of
	// them. Those that don't fit are reported one by one.
	maxSources = 10_000
)

// Kind returns the kind of packet that this package detects.
func Kind() packet.Kind {
	return packet.Kind{
		IPv4: packet.Match{Network: "ip4:1", Mask: 0xff, Value: echoIPv4},
		IPv6: packet.Match{Network: "ip6:58", Mask: 0xff, Value: echoIPv6},
		Start: func(report func(protocol.Hit)) packet.Handler {
			return &handler{report: report, sources: map[pair]*source{}}
		},
	}
}

// pair is who sends to which address.
type pair struct{ from, to netip.Addr }

// source is a source that was reported less than a minute ago.
type source struct {
	timer *time.Timer
	// next is the hit for what arrived since then, if count isn't 0.
	next  protocol.Hit
	ttl   uint8
	count int
}

func (s *source) hit() protocol.Hit {
	hit := s.next
	hit.Detail = protocol.Echo{Count: s.count, TTL: s.ttl}
	return hit
}

// handler reports the first echo request from a source straight away, and then one hit a minute.
type handler struct {
	report func(protocol.Hit)

	mu      sync.Mutex
	sources map[pair]*source
}

// Handle implements packet.Handler.
func (h *handler) Handle(p packet.Packet) {
	who := pair{p.Source, p.Dest}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, known := h.sources[who]; known {
		if s.count == 0 {
			s.next, s.ttl = newHit(p), p.TTL
		}
		s.count++
		return
	}
	if len(h.sources) < maxSources {
		h.sources[who] = &source{timer: time.AfterFunc(every, func() { h.expire(who) })}
	}
	first := source{next: newHit(p), ttl: p.TTL, count: 1}
	h.report(first.hit())
}

func newHit(p packet.Packet) protocol.Hit {
	hit := protocol.NewHit(p.Time)
	hit.Via = protocol.Packet
	hit.Source = protocol.Source{IP: p.Source, Claimed: true}
	hit.Dest = protocol.Dest{IP: p.Dest, Proto: protocol.ICMP}
	return hit
}

// expire reports what a source sent in the last minute, or forgets the source if that's nothing.
func (h *handler) expire(who pair) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sources[who]
	switch {
	case !ok: // Stop was faster.
	case s.count == 0:
		delete(h.sources, who)
	default:
		h.report(s.hit())
		s.count = 0
		s.timer.Reset(every)
	}
}

// Stop implements packet.Handler. It reports what was counted so far.
func (h *handler) Stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for who, s := range h.sources {
		s.timer.Stop()
		if s.count > 0 {
			h.report(s.hit())
		}
		delete(h.sources, who)
	}
}
