package socket

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func listen(t *testing.T) (*net.UDPConn, syscall.RawConn) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	return conn, raw
}

// send sends each text as a datagram, and returns the ones that arrive.
func send(t *testing.T, conn *net.UDPConn, texts ...string) []string {
	t.Helper()
	out, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	for _, text := range texts {
		if _, err := out.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var got []string
	buf := make([]byte, 100)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return got
		}
		got = append(got, string(buf[:n]))
	}
}

func TestRequestInfo(t *testing.T) {
	conn, raw := listen(t)
	if err := RequestInfo(raw, false); err != nil {
		t.Fatalf("IPv4 options on an IPv4 socket: %v", err)
	}
	out, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	if _, err := out.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	data, control := make([]byte, 10), make([]byte, InfoSize)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, n, flags, _, err := conn.ReadMsgUDPAddrPort(data, control)
	if err != nil {
		t.Fatal(err)
	}
	want := Info{Dest: netip.MustParseAddr("127.0.0.1"), Interface: 1}
	if got := ParseInfo(control[:n]); got != want || flags&syscall.MSG_CTRUNC != 0 {
		t.Errorf("info = %+v with flags %x, want %+v", got, flags, want)
	}

	if err := RequestInfo(raw, true); err == nil {
		t.Error("IPv6 options on an IPv4 socket: no error")
	}
	_ = conn.Close()
	if err := RequestInfo(raw, false); err == nil {
		t.Error("closed socket: no error")
	}
}

// message builds what the operating system says about a packet.
func message(level, kind int32, data []byte) []byte {
	b := make([]byte, syscall.CmsgSpace(len(data)))
	h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, kind
	h.SetLen(syscall.CmsgLen(len(data)))
	copy(b[syscall.CmsgLen(0):], data)
	return b
}

func TestParseInfo(t *testing.T) {
	// The interface, then two addresses. For a broadcast they differ, and the second is the one touched.
	v4 := append([]byte{9, 0, 0, 0}, 192, 0, 2, 40, 192, 0, 2, 255)
	v6 := func(ip string) []byte {
		b := netip.MustParseAddr(ip).As16()
		return append(b[:], 9, 0, 0, 0)
	}
	const ip4, info4 = syscall.IPPROTO_IP, syscall.IP_PKTINFO
	const ip6, info6, hops = syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO, syscall.IPV6_HOPLIMIT
	at := func(ip string, hops uint8) Info { return Info{netip.MustParseAddr(ip), 9, hops} }
	for name, tt := range map[string]struct {
		control []byte
		want    Info
	}{
		"IPv4":                   {message(ip4, info4, v4), at("192.0.2.255", 0)},
		"IPv6":                   {message(ip6, info6, v6("2001:db8::40")), at("2001:db8::40", 0)},
		"IPv4 on an IPv6 socket": {message(ip6, info6, v6("::ffff:192.0.2.40")), at("192.0.2.40", 0)},
		"after another message":  {slices.Concat(message(ip4, syscall.IP_TTL, v4), message(ip4, info4, v4)), at("192.0.2.255", 0)},
		"with a hop limit": {slices.Concat(message(ip6, info6, v6("2001:db8::40")), message(ip6, hops, []byte{64, 0, 0, 0})),
			at("2001:db8::40", 64)},
		"nothing":             {nil, Info{}},
		"garbage":             {[]byte{1, 2, 3}, Info{}},
		"other message":       {message(ip4, syscall.IP_TTL, v4), Info{}},
		"IPv4 cut short":      {message(ip4, info4, v4[:8]), Info{}},
		"IPv6 cut short":      {message(ip6, info6, v6("2001:db8::40")[:16]), Info{}},
		"hop limit cut short": {message(ip6, hops, []byte{64}), Info{}},
	} {
		if got := ParseInfo(tt.control); got != tt.want {
			t.Errorf("%s: ParseInfo() = %+v, want %+v", name, got, tt.want)
		}
	}
	if both := len(message(ip6, info6, v6("::1"))) + len(message(ip6, hops, make([]byte, 4))); InfoSize < both {
		t.Errorf("InfoSize = %d, want at least %d", InfoSize, both)
	}
}

func TestDropped(t *testing.T) {
	conn, raw := listen(t)
	if n, err := Dropped(conn); n != 0 || err != nil {
		t.Errorf("Dropped() = %d, %v; want 0", n, err)
	}
	const count = 5000
	if err := SetBuffer(raw, 4096); err != nil {
		t.Fatal(err)
	}
	small := send(t, conn, slices.Repeat([]string{"x"}, count)...)
	lost, err := Dropped(conn)
	if lost == 0 || lost+len(small) != count || err != nil {
		t.Errorf("Dropped() = %d, %v; but %d of %d arrived", lost, err, len(small), count)
	}

	// A bigger buffer holds more. Linux gives less than this, but doesn't fail.
	if err := SetBuffer(raw, 1<<30); err != nil {
		t.Fatal(err)
	}
	got := send(t, conn, slices.Repeat([]string{"x"}, count)...)
	if n, err := Dropped(conn); n-lost+len(got) != count || err != nil {
		t.Errorf("Dropped() = %d, %v; but %d of %d arrived", n-lost, err, len(got), count)
	}
	if len(got) < 10*len(small) {
		t.Errorf("%d datagrams arrived with a big buffer, and %d with a small one", len(got), len(small))
	}
}

// fakeConn has no socket.
type fakeConn struct{ err error }

func (c fakeConn) SyscallConn() (syscall.RawConn, error) { return nil, c.err }

func TestDroppedErrors(t *testing.T) {
	broken := errors.New("broken")
	if _, err := Dropped(fakeConn{broken}); !errors.Is(err, broken) {
		t.Errorf("Dropped() = %v, want %v", err, broken)
	}
	conn, _ := listen(t)
	_ = conn.Close()
	if _, err := Dropped(conn); err == nil {
		t.Error("closed socket: no error")
	}
	// A pipe isn't a socket, so the operating system refuses the question.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = errors.Join(r.Close(), w.Close()) }()
	if _, err := Dropped(r); !errors.Is(err, syscall.ENOTSOCK) {
		t.Errorf("Dropped() = %v, want %v", err, syscall.ENOTSOCK)
	}
}

func TestSetFilter(t *testing.T) {
	conn, raw := listen(t)
	// Let a datagram through if it starts with "a". The filter sees the 8 bytes of the UDP header first.
	err := SetFilter(raw, []syscall.SockFilter{
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: 8},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: 'a', Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 100},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := send(t, conn, "b1", "a1", "", "a2", "b2"); !slices.Equal(got, []string{"a1", "a2"}) {
		t.Errorf("arrived: %q, want a1 and a2", got)
	}
	for name, bad := range map[string][]syscall.SockFilter{"empty": nil, "without an end": {{Code: syscall.BPF_LD}}} {
		if err := SetFilter(raw, bad); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("%s filter: err = %v, want %v", name, err, syscall.EINVAL)
		}
	}
}
