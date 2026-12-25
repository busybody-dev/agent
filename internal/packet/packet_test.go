package packet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
	"github.com/busybody-dev/agent/internal/socket"
)

// These tests use fake sockets. net_raw_test.go uses real ones.

// fakeConn hands out the packets and errors in its queue.
type fakeConn struct {
	queue  chan any
	closed chan struct{}
	raw    syscall.RawConn
	rawErr error
}

func (c *fakeConn) ReadMsgIP(data, _ []byte) (int, int, int, *net.IPAddr, error) {
	select {
	case next := <-c.queue:
		if err, ok := next.(error); ok {
			return 0, 0, 0, nil, err
		}
		return copy(data, next.([]byte)), 0, 0, &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)}, nil
	case <-c.closed:
		return 0, 0, 0, nil, net.ErrClosed
	}
}

func (c *fakeConn) SyscallConn() (syscall.RawConn, error) { return c.raw, c.rawErr }

func (c *fakeConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

// fakeHandler reports the TTL of every packet as the source port.
type fakeHandler struct {
	report  func(protocol.Hit)
	stopped *atomic.Int32
}

func (h fakeHandler) Handle(p Packet) {
	h.report(protocol.Hit{Source: protocol.Source{Port: uint16(p.TTL)}})
}
func (h fakeHandler) Stop() { h.stopped.Add(1) }

func ipv4(ttl uint8, header ...byte) []byte {
	return append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, ttl, 6, 0, 0, 192, 0, 2, 14, 192, 0, 2, 40}, header...)
}

// serve runs packet mode with two fake sockets on a fake clock. It returns the TTLs of the reported packets.
func serve(t *testing.T, trouble func(error), test func(first, second *fakeConn, stop func())) (ttls []uint16, handlersStopped int32, err error) {
	t.Helper()
	var stopped atomic.Int32
	var mu sync.Mutex
	synctest.Test(t, func(t *testing.T) {
		kind := Kind{Start: func(report func(protocol.Hit)) Handler {
			return fakeHandler{report, &stopped}
		}}
		var conns []*fakeConn
		m := &Mode{}
		for range 2 {
			c := &fakeConn{queue: make(chan any, 100), closed: make(chan struct{})}
			conns = append(conns, c)
			m.sources = append(m.sources, &source{kind: kind, match: Match{Mask: 0xff, Value: 8}, conn: c, ignored: loopback})
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			err = m.Serve(ctx, func(h protocol.Hit) {
				mu.Lock()
				defer mu.Unlock()
				ttls = append(ttls, h.Source.Port)
			}, trouble)
		}()
		test(conns[0], conns[1], cancel)
		<-done
		for _, c := range conns {
			<-c.closed
		}
	})
	return ttls, stopped.Load(), err
}

func TestServe(t *testing.T) {
	ttls, stopped, err := serve(t, func(error) {}, func(first, _ *fakeConn, stop func()) {
		first.queue <- ipv4(1, 8)
		first.queue <- ipv4(2, 9) // Another kind.
		first.queue <- ipv4(3)    // Nothing after the IP header.
		first.queue <- []byte("garbage")
		toItself := ipv4(5, 8)
		copy(toItself[16:20], toItself[12:16]) // The destination is the source.
		first.queue <- toItself
		first.queue <- ipv4(4, 8)
		synctest.Wait()
		stop()
	})
	if !slices.Equal(ttls, []uint16{1, 4}) || stopped != 2 || err != nil {
		t.Errorf("reported %v, %d handlers stopped, err = %v; want 1 and 4, 2 handlers, no error", ttls, stopped, err)
	}
}

// A failure that passes must not stop packet mode, or use up the CPU.
func TestReadFailures(t *testing.T) {
	ttls, _, err := serve(t, func(error) {}, func(first, _ *fakeConn, stop func()) {
		for range 20 {
			first.queue <- syscall.ENOMEM
		}
		first.queue <- ipv4(1, 8)
		time.Sleep(5 * time.Second)
		if len(first.queue) < 5 {
			t.Errorf("%d reads left after 5 seconds, want pauses in between", len(first.queue))
		}
		time.Sleep(time.Minute)
		first.queue <- syscall.ENOMEM
		first.queue <- ipv4(2, 8)
		time.Sleep(10 * time.Millisecond) // It was working again, so the pause is short.
		stop()
	})
	if !slices.Equal(ttls, []uint16{1, 2}) || err != nil {
		t.Errorf("reported %v, err = %v; want both packets", ttls, err)
	}
}

// Each socket can fail by itself. Packet mode only works again when all of them do.
func TestTroubleWithSeveralSockets(t *testing.T) {
	var troubles []string
	trouble := func(err error) {
		if err == nil {
			err = errors.New("none")
		}
		troubles = append(troubles, decoy.Reason(err))
	}
	_, _, err := serve(t, trouble, func(first, second *fakeConn, stop func()) {
		for range 12 {
			first.queue <- syscall.ENOMEM
		}
		first.queue <- ipv4(1, 8) // After the second one failed.
		time.Sleep(time.Second)
		for range 20 {
			second.queue <- syscall.ENOBUFS
		}
		second.queue <- ipv4(2, 8)
		time.Sleep(time.Minute)
		stop()
	})
	want := []string{"cannot allocate memory", "cannot allocate memory", "no buffer space available", "none"}
	if !slices.Equal(troubles, want) || err != nil {
		t.Errorf("troubles = %q, err = %v; want %q", troubles, err, want)
	}
}

// If one socket stops working, packet mode must say so instead of working by half.
func TestSocketClosedUnexpectedly(t *testing.T) {
	_, stopped, err := serve(t, func(error) {}, func(first, _ *fakeConn, _ func()) { _ = first.Close() })
	if !errors.Is(err, net.ErrClosed) || stopped != 2 {
		t.Errorf("err = %v with %d handlers stopped, want %v and 2", err, stopped, net.ErrClosed)
	}
}

func TestOpen(t *testing.T) {
	broken := errors.New("broken")
	const no = syscall.EAFNOSUPPORT
	for name, tt := range map[string]struct {
		errs []error // For the first kind over IPv4 and IPv6, then the second.
		open int
		want error
	}{
		"both":         {[]error{nil, nil, nil, nil}, 4, nil},
		"no IPv6":      {[]error{nil, no, nil, no}, 2, nil},
		"no IPv4":      {[]error{no, nil, no, nil}, 2, nil},
		"neither":      {[]error{no, no, no, no}, 0, no},
		"no NET_RAW":   {[]error{syscall.EPERM}, 0, syscall.EPERM},
		"broken later": {[]error{nil, no, broken}, 0, broken},
	} {
		var conns []*fakeConn
		asked := 0
		m, err := open(loopback, func(_ Kind, ipv6 bool, _ int) (*source, error) {
			if ipv6 != (asked%2 == 1) {
				t.Errorf("%s: attempt %d is for IPv6: %v", name, asked, ipv6)
			}
			err := tt.errs[asked]
			asked++
			if err != nil {
				return nil, err
			}
			conns = append(conns, &fakeConn{closed: make(chan struct{})})
			return &source{conn: conns[len(conns)-1]}, nil
		}, make([]Kind, 2))
		if !errors.Is(err, tt.want) || (m == nil) != (tt.want != nil) || m != nil && len(m.sources) != tt.open {
			t.Errorf("%s: open() = %+v, %v; want %d sockets and %v", name, m, err, tt.open, tt.want)
		}
		if tt.want != nil {
			for _, c := range conns {
				<-c.closed // Otherwise the test hangs here.
			}
		}
	}
}

// Every socket has its own number.
func TestDroppedAddsUp(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	raw, err := conn.SyscallConn()
	if err == nil {
		err = socket.SetBuffer(raw, 4096)
	}
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if _, err := conn.WriteTo([]byte("x"), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	one, err := socket.Dropped(conn)
	if one == 0 || err != nil {
		t.Fatalf("one socket dropped %d, %v", one, err)
	}
	m := &Mode{sources: []*source{{conn: &fakeConn{raw: raw}}, {conn: &fakeConn{raw: raw}}}}
	if n, err := m.Dropped(); n != 2*one || err != nil {
		t.Errorf("Dropped() = %d, %v; want %d", n, err, 2*one)
	}
}

func TestDroppedErrors(t *testing.T) {
	broken := errors.New("broken")
	m := &Mode{sources: []*source{{conn: &fakeConn{rawErr: broken}}}}
	if _, err := m.Dropped(); !errors.Is(err, broken) {
		t.Errorf("err = %v, want %v", err, broken)
	}
}

func TestParse(t *testing.T) {
	src, dst := netip.MustParseAddr("192.0.2.14"), netip.MustParseAddr("192.0.2.40")
	with := func(first byte, more int) []byte {
		b := append(ipv4(64), make([]byte, more)...)
		b[0] = first
		return b
	}
	for name, tt := range map[string]struct {
		data   []byte
		header int // How many bytes come after the IP header, or -1 if it's not a packet.
	}{
		"whole":               {ipv4(64, 1, 2, 3), 3},
		"no more":             {ipv4(64), 0},
		"with options":        {with(0x46, 6), 2},
		"longest IP header":   {with(0x4f, 41), 1},
		"cut short":           {ipv4(64)[:19], -1},
		"nothing":             {nil, -1},
		"options cut short":   {with(0x46, 3), -1},
		"header length of 16": {with(0x44, 20), -1},
		"header length of 0":  {with(0x40, 20), -1},
		"wrong version":       {with(0x65, 20), -1},
	} {
		p, ok := parse(tt.data, nil, socket.Info{}, false)
		if ok != (tt.header >= 0) || ok && (len(p.Header) != tt.header || p.Source != src || p.Dest != dst || p.TTL != 64 || p.Time.IsZero()) {
			t.Errorf("%s: parse() = %+v, %v", name, p, ok)
		}
	}
	info := socket.Info{Dest: netip.MustParseAddr("2001:db8::40"), HopLimit: 63}
	p, ok := parse([]byte{1, 2}, &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"}, info, true)
	p.Time = time.Time{}
	want := Packet{Source: netip.MustParseAddr("fe80::1"), Dest: info.Dest, TTL: 63, Header: []byte{1, 2}}
	if !ok || !reflect.DeepEqual(p, want) {
		t.Errorf("IPv6: parse() = %+v, %v; want %+v", p, ok, want)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(ipv4(64, 1, 2, 3))
	f.Add([]byte{0x4f})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, ok := parse(data, nil, socket.Info{}, false)
		if ok && (len(p.Header) > len(data)-20 || !p.Source.Is4() || !p.Dest.Is4()) {
			t.Errorf("parse(%x) = %+v", data, p)
		}
		_ = Match{Offset: 13, Mask: 0xff}.matches(p.Header)
	})
}
