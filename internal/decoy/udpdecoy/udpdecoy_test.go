package udpdecoy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests send real datagrams over loopback.

// start opens a decoy on a free port. stop shuts it down and returns what Serve returned.
func start(t *testing.T) (port string, hits chan protocol.Hit, stop func() error) {
	t.Helper()
	d, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hits = make(chan protocol.Hit, 1000)
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, func(h protocol.Hit) { hits <- h }) }()
	return fmt.Sprint(d.port), hits, func() error {
		cancel()
		return <-done
	}
}

func dial(t *testing.T, host, port string) *net.UDPConn {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*net.UDPConn)
}

func send(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatal(err)
	}
}

func next(t *testing.T, hits chan protocol.Hit) (protocol.Hit, protocol.Capture) {
	t.Helper()
	select {
	case h := <-hits:
		return h, h.Detail.(protocol.Capture)
	case <-time.After(10 * time.Second):
		t.Fatal("no hit")
		panic("unreachable")
	}
}

// check sends a datagram to host and checks everything in the hit.
func check(t *testing.T, host string) {
	t.Helper()
	port, hits, stop := start(t)
	conn := dial(t, host, port)
	sent := []byte("\x00\xffhello\r\n")
	send(t, conn, sent)

	hit, capture := next(t, hits)
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	remote := conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	if hit.Via != protocol.Listener || *hit.Decoy != (protocol.Decoy{Type: "udp", Port: remote.Port()}) ||
		hit.Source != (protocol.Source{IP: local.Addr(), Port: local.Port(), Claimed: true}) ||
		hit.Dest != (protocol.Dest{IP: netip.MustParseAddr(host), Port: remote.Port(), Proto: "udp"}) {
		t.Errorf("wrong hit: %+v, decoy %+v", hit, *hit.Decoy)
	}
	if !bytes.Equal(capture.Bytes, sent) || capture.BytesIn != len(sent) || capture.Truncated || capture.Partial ||
		capture.DurationMS != nil {
		t.Errorf("wrong capture: %+v", capture)
	}

	if err := stop(); err != nil {
		t.Errorf("Serve() = %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the decoy replied: %d bytes, %v", n, err)
	}
	if len(hits) != 0 {
		t.Errorf("%d more hits, want one per datagram", len(hits))
	}
}

func TestRecordsIPv4(t *testing.T) { check(t, "127.0.0.1") }

// The machine can have several addresses. The hit must say which one was touched.
func TestRecordsTheAddressTouched(t *testing.T) { check(t, "127.0.0.2") }

func TestRecordsIPv6(t *testing.T) {
	probe, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		// GitHub Actions sets CI. A skipped test looks like a passing one there, so fail instead.
		if os.Getenv("CI") != "" {
			t.Fatal("the pipeline must test IPv6:", err)
		}
		t.Skip("this machine has no IPv6:", err)
	}
	_ = probe.Close()
	check(t, "::1")
}

func TestDatagramSizes(t *testing.T) {
	port, hits, stop := start(t)
	conn := dial(t, "127.0.0.1", port)
	for _, size := range []int{0, 1, 65507} { // 65507 is the most that fits in a datagram over IPv4.
		sent := bytes.Repeat([]byte("x"), size)
		send(t, conn, sent)
		_, capture := next(t, hits)
		if !bytes.Equal(capture.Bytes, sent) || capture.BytesIn != size || capture.Truncated {
			t.Errorf("sent %d bytes: bytes_in %d, captured %d, truncated %v",
				size, capture.BytesIn, len(capture.Bytes), capture.Truncated)
		}
	}
	_ = stop()
}

func TestOneHitPerDatagram(t *testing.T) {
	port, hits, stop := start(t)
	conn := dial(t, "127.0.0.1", port)
	const count = 100
	for i := range count {
		send(t, conn, fmt.Appendf(nil, "datagram %03d", i))
	}
	// Read them all before checking, so that a later datagram overwriting an earlier hit would show.
	var captures []protocol.Capture
	ids := map[string]bool{}
	for range count {
		hit, capture := next(t, hits)
		captures = append(captures, capture)
		ids[hit.ID] = true
	}
	for i, capture := range captures {
		if want := fmt.Sprintf("datagram %03d", i); string(capture.Bytes) != want {
			t.Errorf("hit %d holds %q, want %q", i, capture.Bytes, want)
		}
	}
	if len(ids) != count {
		t.Errorf("%d different IDs, want %d", len(ids), count)
	}
	_ = stop()
}

// The operating system drops datagrams that arrive faster than they're read. They must be counted, and only
// for the port they were sent to.
func TestDropped(t *testing.T) {
	flooded, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	conn := dial(t, "127.0.0.1", fmt.Sprint(flooded.port))
	const count = 5000
	for range count { // Nothing reads them yet.
		send(t, conn, []byte("x"))
	}
	if n, err := quiet.Dropped(); n != 0 || err != nil {
		t.Errorf("the other decoy dropped %d, %v; want 0", n, err)
	}
	dropped, err := flooded.Dropped()
	if dropped == 0 || err != nil {
		t.Errorf("Dropped() = %d, %v; want some", dropped, err)
	}

	recorded := make(chan struct{}, count)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- flooded.Serve(ctx, func(protocol.Hit) { recorded <- struct{}{} }) }()
	for range count - dropped {
		select {
		case <-recorded:
		case <-time.After(10 * time.Second):
			t.Fatalf("recorded fewer than %d hits, but %d of %d were dropped", count-dropped, dropped, count)
		}
	}
	cancel()
	<-done
	if len(recorded) != 0 {
		t.Errorf("%d more hits than sent", len(recorded))
	}
	if _, err := flooded.Dropped(); err == nil {
		t.Error("no error for a closed port")
	}
	_ = quiet.conn.Close()
}

func TestDroppedErrors(t *testing.T) {
	broken := errors.New("broken")
	if _, err := (&Decoy{conn: &fakeConn{socketErr: broken}}).Dropped(); !errors.Is(err, broken) {
		t.Errorf("Dropped() = %v, want %v", err, broken)
	}
	// A pipe isn't a socket, so the operating system refuses the question.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = errors.Join(r.Close(), w.Close()) }()
	pipe, err := r.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Decoy{conn: &fakeConn{socket: pipe}}).Dropped(); !errors.Is(err, syscall.ENOTSOCK) {
		t.Errorf("Dropped() = %v, want %v", err, syscall.ENOTSOCK)
	}
}

func TestListenOnATakenPort(t *testing.T) {
	taken, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	port := taken.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if _, err := Listen(port); err == nil || decoy.Reason(err) != "address in use" {
		t.Errorf("Listen() = %v, want address in use", err)
	}
}

func TestStoppingFreesThePort(t *testing.T) {
	d, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.Serve(ctx, func(protocol.Hit) {}); err != nil {
		t.Errorf("Serve() = %v", err)
	}
	again, err := Listen(d.port)
	if err != nil {
		t.Fatalf("the port is still open: %v", err)
	}
	_ = again.conn.Close()
}

func TestRequestDestinationErrors(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := requestDestination("udp4", "", socket); err != nil {
		t.Errorf("IPv4 option on an IPv4 socket: %v", err)
	}
	if err := requestDestination("udp6", "", socket); err == nil {
		t.Error("IPv6 option on an IPv4 socket: no error")
	}
	_ = conn.Close()
	if err := requestDestination("udp4", "", socket); err == nil {
		t.Error("closed socket: no error")
	}
}

// message builds what the operating system says about a datagram.
func message(level, kind int32, data []byte) []byte {
	b := make([]byte, syscall.CmsgSpace(len(data)))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, kind
	h.SetLen(syscall.CmsgLen(len(data)))
	copy(b[syscall.CmsgLen(0):], data)
	return b
}

func TestDestination(t *testing.T) {
	// The interface, then two addresses. For a broadcast they differ, and the second is the one touched.
	v4 := append([]byte{9, 0, 0, 0}, 192, 0, 2, 40, 192, 0, 2, 255)
	v6 := func(ip string) []byte {
		b := netip.MustParseAddr(ip).As16()
		return append(b[:], 9, 0, 0, 0)
	}
	const ip4, info4 = syscall.IPPROTO_IP, syscall.IP_PKTINFO
	const ip6, info6 = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO
	for name, tt := range map[string]struct {
		control []byte
		want    string
	}{
		"IPv4":                   {message(ip4, info4, v4), "192.0.2.255"},
		"IPv6":                   {message(ip6, info6, v6("2001:db8::40")), "2001:db8::40"},
		"IPv4 on an IPv6 socket": {message(ip6, info6, v6("::ffff:192.0.2.40")), "192.0.2.40"},
		"after another message":  {append(message(ip4, syscall.IP_TTL, v4), message(ip4, info4, v4)...), "192.0.2.255"},
		"nothing":                {nil, "invalid IP"},
		"garbage":                {[]byte{1, 2, 3}, "invalid IP"},
		"other message":          {message(ip4, syscall.IP_TTL, v4), "invalid IP"},
		"IPv4 cut short":         {message(ip4, info4, v4[:8]), "invalid IP"},
		"IPv6 cut short":         {message(ip6, info6, v6("2001:db8::40")[:8]), "invalid IP"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := destination(tt.control).String(); got != tt.want {
				t.Errorf("destination() = %s, want %s", got, tt.want)
			}
		})
	}
}

// The tests below use a fake socket and a fake clock.

// fakeConn hands out the datagrams and errors put in its queue.
type fakeConn struct {
	queue  chan any
	closed chan struct{}
	close  func()
	// beforeRead runs just before a datagram is handed out, if set.
	beforeRead func()

	socket    syscall.RawConn
	socketErr error
}

func newFakeConn() *fakeConn {
	c := &fakeConn{queue: make(chan any), closed: make(chan struct{})}
	c.close = sync.OnceFunc(func() { close(c.closed) })
	return c
}

func (c *fakeConn) ReadMsgUDPAddrPort(data, _ []byte) (int, int, int, netip.AddrPort, error) {
	select {
	case v := <-c.queue:
		if err, ok := v.(error); ok {
			return 0, 0, 0, netip.AddrPort{}, err
		}
		if c.beforeRead != nil {
			c.beforeRead()
		}
		return copy(data, v.(string)), 0, 0, netip.MustParseAddrPort("[::ffff:192.0.2.14]:5353"), nil
	case <-c.closed:
		return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *fakeConn) SyscallConn() (syscall.RawConn, error) { return c.socket, c.socketErr }

func (c *fakeConn) Close() error {
	c.close()
	return nil
}

// serve runs test against a decoy on a fake clock, then stops it. stopping is how long that took.
func serve(t *testing.T, test func(c *fakeConn, cancel func())) (hits []protocol.Hit, stopping time.Duration, err error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		c := newFakeConn()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- (&Decoy{conn: c, port: 161}).Serve(ctx, func(h protocol.Hit) { hits = append(hits, h) })
		}()
		test(c, cancel)
		begin := time.Now()
		cancel()
		err = <-done
		stopping = time.Since(begin)
	})
	return hits, stopping, err
}

// A failure to read must not stop the decoy or use up the CPU.
func TestReadFailures(t *testing.T) {
	var waited, again time.Duration
	hits, stopping, err := serve(t, func(c *fakeConn, _ func()) {
		begin := time.Now()
		for range 20 {
			c.queue <- syscall.ENOMEM
		}
		c.queue <- "first"
		waited = time.Since(begin)

		// After a success, the wait starts small again.
		c.queue <- syscall.ENOMEM
		begin = time.Now()
		c.queue <- "second"
		again = time.Since(begin)

		for range 10 {
			c.queue <- syscall.ENOMEM
		}
		synctest.Wait()
	})
	if err != nil || len(hits) != 2 {
		t.Fatalf("Serve() = %v with %d hits, want 2 hits", err, len(hits))
	}
	if hits[0].Source.IP.String() != "192.0.2.14" {
		t.Errorf("source = %v, want IPv4 shown as IPv4", hits[0].Source.IP)
	}
	if waited < 10*time.Second || waited > 20*time.Second {
		t.Errorf("waited %v over 20 failures, want growing waits of at most 1s", waited)
	}
	if again != 5*time.Millisecond {
		t.Errorf("waited %v after a success, want 5ms", again)
	}
	if stopping != 0 {
		t.Errorf("stopping took %v, want no wait for the retry", stopping)
	}
}

func TestSocketClosedUnexpectedly(t *testing.T) {
	_, _, err := serve(t, func(c *fakeConn, _ func()) {
		_ = c.Close()
		synctest.Wait()
	})
	if !errors.Is(err, net.ErrClosed) {
		t.Errorf("Serve() = %v, want an error, because the decoy is dead", err)
	}
}

// A datagram that arrives just as the decoy stops is still a hit.
func TestDatagramWhileStopping(t *testing.T) {
	hits, _, err := serve(t, func(c *fakeConn, cancel func()) {
		c.beforeRead = cancel
		c.queue <- "late"
	})
	if err != nil || len(hits) != 1 {
		t.Errorf("Serve() = %v with %d hits, want 1 hit", err, len(hits))
	}
}
