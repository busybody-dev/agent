package packet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
	"github.com/busybody-dev/agent/internal/socket"
)

const (
	// maxPacket is how much of a packet is read. It fits the largest IPv4 header and the start of a TCP header.
	// What a packet carries is never read.
	maxPacket = 128
	// buffer is how many bytes Linux keeps until they're read. A fast scan sends hundreds of packets at once.
	// Linux counts much more than their size, and gives less if its own limit is lower (net.core.rmem_max).
	buffer = 4 << 20
	// loopback is the number of the interface that a machine uses to talk to itself. It's always 1 on Linux.
	loopback = 1
	// arrivedOn is where a filter finds the number of the interface that a packet arrived on: SKF_AD_OFF plus
	// SKF_AD_IFINDEX in linux/filter.h.
	arrivedOn = 1<<32 - 0x1000 + 8
)

// Packet is a packet that arrived. Everything in it is hostile.
type Packet struct {
	Time         time.Time
	Source, Dest netip.Addr
	// TTL is also called the hop limit in IPv6.
	TTL uint8
	// Header is the start of the TCP or ICMP header. It can be cut short. It's only valid until the handler
	// returns.
	Header []byte
}

// Kind is a kind of packet to detect.
type Kind struct {
	IPv4, IPv6 Match
	// Start is called when packet mode starts, once for each version of IP. It returns what handles the packets.
	Start func(report func(protocol.Hit)) Handler
}

// Match says which packets are of a kind: those of an IP protocol with a certain value in one byte of the
// header.
type Match struct {
	// Network is the IP protocol, as the net package writes it, such as "ip4:6" for TCP over IPv4.
	Network string
	// Offset is the byte in the TCP or ICMP header to look at. The bits in Mask must have the value in Value.
	Offset, Mask, Value uint8
}

// Handler handles the packets of one kind.
type Handler interface {
	// Handle is called for every packet, one at a time. It must not block.
	Handle(p Packet)
	// Stop reports what's left. Handle isn't called any more.
	Stop()
}

// Mode is packet mode. It works like a decoy, except that it has no port of its own.
type Mode struct {
	sources []*source
}

var _ decoy.Decoy = (*Mode)(nil)

// source reads one kind of packet, over one version of IP.
type source struct {
	kind    Kind
	match   Match // The one of the kind for this version of IP.
	conn    conn
	ipv6    bool
	ignored int
}

// conn is the part of net.IPConn that's used. It has no way to send, so packet mode can't reply.
type conn interface {
	ReadMsgIP(data, control []byte) (n, controlN, flags int, from *net.IPAddr, err error)
	SyscallConn() (syscall.RawConn, error)
	Close() error
}

// Open starts to detect these kinds of packets. It fails with a permission error without NET_RAW.
func Open(kinds ...Kind) (mode *Mode, err error) {
	withNetRaw(func() { mode, err = open(loopback, listen, kinds) })
	return mode, err
}

// open is Open. It ignores what arrives on the network interface with the number ignored, and what has the same source
// and destination. If ignored is 0, it ignores nothing. The agent must ignore what the machine sends to itself, because
// it would report its own connection to a hub or proxy on the same machine, and connect again for that.
func open(ignored int, listen func(kind Kind, ipv6 bool, ignored int) (*source, error), kinds []Kind) (*Mode, error) {
	m := &Mode{}
	var missing error
	for _, kind := range kinds {
		for _, ipv6 := range []bool{false, true} {
			s, err := listen(kind, ipv6, ignored)
			switch {
			case err == nil:
				s.ignored = ignored
				m.sources = append(m.sources, s)
			case errors.Is(err, syscall.EAFNOSUPPORT):
				missing = err // The machine doesn't have this version of IP.
			default:
				m.close()
				return nil, err
			}
		}
	}
	if len(m.sources) == 0 {
		return nil, missing
	}
	return m, nil
}

func listen(kind Kind, ipv6 bool, ignored int) (*source, error) {
	match, address := kind.IPv4, "0.0.0.0"
	if ipv6 {
		match, address = kind.IPv6, "::"
	}
	config := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return errors.Join(socket.SetBuffer(c, buffer), socket.SetFilter(c, match.filter(ipv6, ignored)), socket.RequestInfo(c, ipv6))
	}}
	c, err := config.ListenPacket(context.Background(), match.Network, address)
	if err != nil {
		return nil, err
	}
	return &source{kind: kind, match: match, conn: c.(*net.IPConn), ipv6: ipv6}, nil
}

// filter returns a program that Linux runs on every packet to find the ones that match. It leaves out what arrives on
// the ignored interface, if any. Only Linux can always tell: the packet doesn't show it when a firewall
// changed its source, as Docker's does, and the information that comes with it names another interface.
func (m Match) filter(ipv6 bool, ignored int) []syscall.SockFilter {
	var start []syscall.SockFilter
	if ignored != 0 {
		start = []syscall.SockFilter{
			{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: arrivedOn},
			{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: uint32(ignored), Jf: 1},
			{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
		}
	}
	// An IPv6 socket sees the TCP or ICMP header only. An IPv4 socket sees the IP header first, and its length
	// is in the first byte.
	load := []syscall.SockFilter{{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: uint32(m.Offset)}}
	if !ipv6 {
		load = []syscall.SockFilter{
			{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH},
			{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_IND, K: uint32(m.Offset)},
		}
	}
	return append(append(start, load...),
		syscall.SockFilter{Code: syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K, K: uint32(m.Mask)},
		syscall.SockFilter{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: uint32(m.Value), Jf: 1},
		syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: maxPacket},
		syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	)
}

// matches checks the same as the filter, except for the interface. A few packets can arrive before Linux has the filter, and some systems
// that imitate Linux ignore it.
func (m Match) matches(header []byte) bool {
	return len(header) > int(m.Offset) && header[m.Offset]&m.Mask == m.Value
}

func (m *Mode) close() {
	for _, s := range m.sources {
		_ = s.conn.Close()
	}
}

// Serve implements decoy.Decoy.
func (m *Mode) Serve(ctx context.Context, report func(protocol.Hit), trouble func(error)) error {
	stop := context.AfterFunc(ctx, m.close)
	defer stop()
	var reading sync.WaitGroup
	errs := make([]error, len(m.sources))
	var mu sync.Mutex
	troubles := make([]error, len(m.sources))
	for i, s := range m.sources {
		// One source that works again doesn't mean that the others do.
		troubled := func(err error) {
			mu.Lock()
			defer mu.Unlock()
			troubles[i] = err
			trouble(errors.Join(troubles...))
		}
		reading.Go(func() {
			if errs[i] = s.read(ctx, s.kind.Start(report), troubled); errs[i] != nil {
				m.close() // Without this one, packet mode only half works.
			}
		})
	}
	reading.Wait()
	return errors.Join(errs...)
}

func (s *source) read(ctx context.Context, handler Handler, trouble func(error)) error {
	defer handler.Stop()
	data, control := make([]byte, maxPacket), make([]byte, socket.InfoSize)
	retry := decoy.Retry{Trouble: trouble}
	for {
		n, controlN, _, from, err := s.conn.ReadMsgIP(data, control)
		switch {
		case err == nil:
			retry.Reset()
			info := socket.ParseInfo(control[:controlN])
			p, ok := parse(data[:n], from, info, s.ipv6)
			// A machine that connects to its own network address uses that as the source too.
			toItself := info.Interface == s.ignored || p.Source == p.Dest
			if ok && s.match.matches(p.Header) && (s.ignored == 0 || !toItself) {
				handler.Handle(p)
			}
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			retry.Wait(ctx, err)
		}
	}
}

// parse reads what a socket received. It returns false if that isn't a packet.
func parse(data []byte, from *net.IPAddr, info socket.Info, ipv6 bool) (Packet, bool) {
	p := Packet{Time: time.Now()}
	if ipv6 {
		// Linux keeps the IPv6 header to itself.
		ip, _ := netip.AddrFromSlice(from.IP)
		p.Source, p.Dest, p.TTL, p.Header = decoy.PlainIP(ip), info.Dest, info.HopLimit, data
		return p, true
	}
	const minHeader = 20
	if len(data) < minHeader {
		return Packet{}, false
	}
	size := int(data[0]&0xf) * 4
	if data[0]>>4 != 4 || size < minHeader || size > len(data) {
		return Packet{}, false
	}
	p.TTL = data[8]
	p.Source, p.Dest = netip.AddrFrom4([4]byte(data[12:16])), netip.AddrFrom4([4]byte(data[16:20]))
	p.Header = data[size:]
	return p, true
}

// Dropped implements decoy.Decoy. Linux drops packets that arrive faster than the agent can read them.
func (m *Mode) Dropped() (int, error) {
	total := 0
	var errs []error
	for _, s := range m.sources {
		n, err := socket.Dropped(s.conn)
		total += n
		errs = append(errs, err)
	}
	return total, errors.Join(errs...)
}
