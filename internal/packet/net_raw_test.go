package packet_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/packet"
	"github.com/busybody-dev/agent/internal/packet/icmp"
	"github.com/busybody-dev/agent/internal/packet/stealth"
	"github.com/busybody-dev/agent/internal/packet/syn"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests send real packets over loopback. They need NET_RAW. The pipeline runs them with and without it,
// and sets NET_RAW to "yes" or "no" to say which, so that a test can't quietly do the wrong one.

// start starts packet mode with everything it can detect. Without NET_RAW it checks that this fails the way the
// agent expects, and returns false. before runs when Linux
// already keeps packets, but nothing reads them yet. stop ends packet mode and returns the hits.
func start(t *testing.T, open func(...packet.Kind) (*packet.Mode, error), before ...func()) (m *packet.Mode, stop func() []protocol.Hit, ok bool) {
	t.Helper()
	decoys := map[uint16]string{22: "ssh"}
	m, err := open(syn.Kind(decoys), stealth.Kind(decoys), icmp.Kind())
	switch want := os.Getenv("NET_RAW"); {
	case err == nil && want == "no":
		t.Fatal("packet mode works, but this run is meant to be without NET_RAW")
	case err != nil && (want == "yes" || !errors.Is(err, fs.ErrPermission)):
		t.Fatalf("packet mode doesn't work: %v", err)
	case err != nil:
		t.Log("there is no NET_RAW, so only the error was tested")
		return nil, nil, false
	}
	for _, f := range before {
		f()
	}
	hits := make(chan protocol.Hit, 10_000)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, func(h protocol.Hit) { hits <- h }, func(error) {}) }()
	return m, func() []protocol.Hit {
		t.Helper()
		time.Sleep(100 * time.Millisecond) // Until everything that was sent has been read.
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve() = %v", err)
		}
		close(hits)
		var all []protocol.Hit
		for h := range hits {
			all = append(all, h)
		}
		return all
	}, true
}

// loopbacks returns the loopback addresses of this machine.
func loopbacks(t *testing.T) []string {
	t.Helper()
	l, err := net.Listen("tcp", "[::1]:0")
	if err == nil {
		_ = l.Close()
		return []string{"127.0.0.1", "::1"}
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("this machine has no IPv6: %v", err)
	}
	return []string{"127.0.0.1"}
}

// closedPort returns a port that nothing listens on.
func closedPort(t *testing.T, ip string) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return netip.MustParseAddrPort(l.Addr().String()).Port()
}

func dial(ip string, port uint16) (net.Conn, error) {
	return net.Dial("tcp", netip.AddrPortFrom(netip.MustParseAddr(ip), port).String())
}

// to returns the hits on one address and port.
func to(hits []protocol.Hit, ip string, port uint16) []protocol.Hit {
	var found []protocol.Hit
	for _, h := range hits {
		if h.Dest.IP.String() == ip && h.Dest.Port == port {
			found = append(found, h)
		}
	}
	return found
}

func TestSYN(t *testing.T) {
	for _, ip := range loopbacks(t) {
		m, stop, ok := start(t, packet.OpenLoopback)
		if !ok {
			return
		}
		closed := closedPort(t, ip)
		if _, err := dial(ip, closed); err == nil {
			t.Fatal("the port isn't closed")
		}

		// A whole connection with a lot of data has just one SYN. The rest must never get to the agent.
		l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		open := netip.MustParseAddrPort(l.Addr().String()).Port()
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1<<20)
			for err == nil {
				_, err = conn.Read(buf)
			}
			_ = conn.Close()
		}()
		conn, err := dial(ip, open)
		if err != nil {
			t.Fatal(err)
		}
		for range 100 {
			if _, err := conn.Write(make([]byte, 1<<20)); err != nil {
				t.Fatal(err)
			}
		}
		from := netip.MustParseAddrPort(conn.LocalAddr().String()).Port()
		_ = conn.Close()
		_ = l.Close()
		if n, err := m.Dropped(); n != 0 || err != nil {
			t.Errorf("%s: Dropped() = %d, %v; want 0", ip, n, err)
		}

		hits := stop()
		if got := to(hits, ip, closed); len(got) != 1 {
			t.Errorf("%s: %d hits on the closed port, want 1", ip, len(got))
		}
		got := to(hits, ip, open)
		if len(got) != 1 {
			t.Fatalf("%s: %d hits for a whole connection, want 1", ip, len(got))
		}
		h := got[0]
		detail, _ := h.Detail.(protocol.SYN)
		if h.Via != protocol.Packet || h.Source != (protocol.Source{IP: netip.MustParseAddr(ip), Port: from, Claimed: true}) ||
			h.Dest.Proto != "tcp" || h.Decoy != nil || detail.TTL != 64 || detail.Window == 0 {
			t.Errorf("%s: wrong hit: %+v", ip, h)
		}
	}
}

// Each scan is reported once, with its flags. The rest of a connection, and what a closed port answers, never are.
func TestStealth(t *testing.T) {
	const from, port = 40000, 22
	for _, ip := range loopbacks(t) {
		_, stop, ok := start(t, packet.OpenLoopback)
		if !ok {
			return
		}
		network := "ip4:6"
		if strings.Contains(ip, ":") {
			network = "ip6:6"
		}
		conn, err := net.ListenPacket(network, ip)
		if err != nil {
			t.Fatal(err)
		}
		for _, flags := range []byte{packet.FIN, 0, packet.FIN | packet.PSH | packet.URG, // The scans.
			packet.ACK, packet.FIN | packet.ACK, packet.PSH | packet.ACK, packet.RST, packet.RST | packet.ACK, packet.SYN | packet.ACK} {
			header := make([]byte, 20)
			binary.BigEndian.PutUint16(header, from)
			header[3], header[12], header[packet.FlagsAt], header[14] = port, 5<<4, flags, 4
			if _, err := conn.WriteTo(header, &net.IPAddr{IP: net.ParseIP(ip)}); err != nil {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
		var got []string
		for _, h := range to(stop(), ip, port) {
			if h.Source.Port != from {
				continue // Another test's.
			}
			detail, ok := h.Detail.(protocol.Stealth)
			if !ok || h.Via != protocol.Packet || h.Source != (protocol.Source{IP: netip.MustParseAddr(ip), Port: from, Claimed: true}) ||
				h.Dest.Proto != "tcp" || h.Decoy == nil || h.Decoy.Type != "ssh" || detail.TTL != 64 || detail.Window != 1024 {
				t.Errorf("%s: wrong hit: %+v", ip, h)
			}
			got = append(got, strings.Join(detail.Flags, "+"))
		}
		if want := []string{"fin", "", "fin+psh+urg"}; !slices.Equal(got, want) {
			t.Errorf("%s: hits with flags %q, want %q", ip, got, want)
		}
	}
}

func TestICMP(t *testing.T) {
	for _, ip := range loopbacks(t) {
		_, stop, ok := start(t, packet.OpenLoopback)
		if !ok {
			return
		}
		network, request, answer := "ip4:1", byte(8), byte(0)
		if strings.Contains(ip, ":") {
			network, request, answer = "ip6:58", 128, 129
		}
		conn, err := net.ListenPacket(network, ip)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []byte{request, request, answer, 3, request} {
			// The type, and what makes the checksum right for IPv4. Linux adds it for IPv6.
			message := []byte{kind, 0, 0xff - kind, 0xff, 0, 0, 0, 0}
			if _, err := conn.WriteTo(message, &net.IPAddr{IP: net.ParseIP(ip)}); err != nil {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
		var counts []int
		for _, h := range to(stop(), ip, 0) {
			detail, _ := h.Detail.(protocol.Echo)
			counts = append(counts, detail.Count)
			if h.Via != protocol.Packet || h.Source != (protocol.Source{IP: netip.MustParseAddr(ip), Claimed: true}) ||
				h.Dest.Proto != "icmp" || detail.TTL != 64 {
				t.Errorf("%s: wrong hit: %+v", ip, h)
			}
		}
		if len(counts) != 2 || counts[0] != 1 || counts[1] != 2 {
			t.Errorf("%s: hits with counts %v, want the first request and then the other 2", ip, counts)
		}
	}
}

// ownAddress returns the address of this machine in its network.
func ownAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ip := a.(*net.IPNet).IP; ip.To4() != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("this machine has no network")
	}
	return "127.0.0.2"
}

// A fast scan sends hundreds of packets at once. They must all fit until the agent gets to read them.
func TestBurst(t *testing.T) {
	const count = 400
	m, stop, ok := start(t, packet.OpenLoopback, func() {
		conn, err := net.ListenPacket("ip4:1", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		for range count {
			if _, err := conn.WriteTo([]byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, &net.IPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
				t.Fatal(err)
			}
		}
	})
	if !ok {
		return
	}
	if n, err := m.Dropped(); n != 0 || err != nil {
		t.Errorf("Dropped() = %d, %v; want 0", n, err)
	}
	total := 0
	for _, h := range to(stop(), "127.0.0.1", 0) {
		total += h.Detail.(protocol.Echo).Count
	}
	if total != count {
		t.Errorf("%d echo requests reported, want %d", total, count)
	}
}

// send sends a SYN to port 1 and an echo request. from doesn't have to be an address of this machine over IPv6.
func send(t *testing.T, from, to string) {
	t.Helper()
	const freebind = 78 // IPV6_FREEBIND in linux/in6.h.
	tcp, icmp, echo := "ip4:6", "ip4:1", []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}
	config := net.ListenConfig{}
	if strings.Contains(to, ":") {
		tcp, icmp, echo = "ip6:6", "ip6:58", []byte{128, 0, 0, 0, 0, 0, 0, 0} // Linux adds the checksum.
		config.Control = func(_, _ string, c syscall.RawConn) error {
			var optionErr error
			err := c.Control(func(fd uintptr) {
				optionErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, freebind, 1)
			})
			return errors.Join(err, optionErr)
		}
	}
	syn := make([]byte, 20)
	syn[3], syn[12], syn[13] = 1, 5<<4, 2 // The port, the length of the header, and the flags.
	for network, message := range map[string][]byte{tcp: syn, icmp: echo} {
		conn, err := config.ListenPacket(t.Context(), network, from)
		if err != nil {
			t.Fatal(err)
		}
		_, err = conn.WriteTo(message, &net.IPAddr{IP: net.ParseIP(to)})
		if err := errors.Join(err, conn.Close()); err != nil {
			t.Fatalf("%s from %s to %s: %v", network, from, to, err)
		}
	}
}

// Packet mode must report what comes from other machines. If it ignored everything, TestIgnoresTheMachineItself would
// pass too. Only the number of the interface to ignore differs from what the agent does.
func TestReportsOtherInterfaces(t *testing.T) {
	from := map[string]string{"127.0.0.1": "127.0.0.2", "::1": "2001:db8::14"}
	for _, ip := range loopbacks(t) {
		_, stop, ok := start(t, packet.OpenIgnoringAnother)
		if !ok {
			return
		}
		send(t, from[ip], ip)
		hits := stop()
		for port, what := range []string{"echo request", "SYN"} {
			// Other tests can run at the same time, and use this address too.
			got := slices.DeleteFunc(to(hits, ip, uint16(port)), func(h protocol.Hit) bool { return h.Source.IP.String() != from[ip] })
			if len(got) != 1 {
				t.Errorf("%s: %d hits for the %s from %s, want 1", ip, len(got), what, from[ip])
			}
		}
	}
}

// An agent may reach its hub through a proxy on the same machine. If it reported those connections, each report
// would cause another one.
func TestIgnoresTheMachineItself(t *testing.T) {
	_, stop, ok := start(t, packet.Open)
	if !ok {
		return
	}
	var ports []uint16
	ips := append(loopbacks(t), ownAddress(t))
	for _, ip := range ips {
		port := closedPort(t, ip)
		ports = append(ports, port)
		if _, err := dial(ip, port); err == nil {
			t.Fatal("the port isn't closed")
		}
	}
	// The source can also be another address than the one it connects to. Docker does that to connections from the machine
	// to its own address in a Docker network.
	own := ownAddress(t)
	ips, ports = append(ips, own), append(ports, closedPort(t, own))
	from := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	if _, err := from.Dial("tcp", netip.AddrPortFrom(netip.MustParseAddr(own), ports[len(ports)-1]).String()); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("connecting from 127.0.0.1: %v", err)
	}
	for _, ip := range ips {
		send(t, ip, ip)
	}
	send(t, "127.0.0.1", own)
	hits := stop()
	for i, ip := range ips {
		if got := slices.Concat(to(hits, ip, ports[i]), to(hits, ip, 1), to(hits, ip, 0)); len(got) != 0 {
			t.Errorf("%s: %d hits, want 0: %+v", ip, len(got), got)
		}
	}
}
