package decoy

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

func TestReason(t *testing.T) {
	bind := func(errno syscall.Errno) error {
		return &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", errno)}
	}
	for want, err := range map[string]error{
		"address in use":    bind(syscall.EADDRINUSE),
		"permission denied": bind(syscall.EACCES),
		"something else":    errors.New("something else"),
	} {
		if got := Reason(err); got != want {
			t.Errorf("Reason(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestTCPEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.14:1":          "192.0.2.14",
		"[::ffff:192.0.2.14]:1": "192.0.2.14",
		"[2001:db8::1]:1":       "2001:db8::1",
		"[fe80::1%eth0]:1":      "fe80::1",
	} {
		ip, port := TCPEndpoint(net.TCPAddrFromAddrPort(netip.MustParseAddrPort(in)))
		if ip.String() != want || port != 1 {
			t.Errorf("TCPEndpoint(%s) = %v, %d; want %s, 1", in, ip, port, want)
		}
	}
	for _, unknown := range []net.Addr{nil, (*net.TCPAddr)(nil), &net.UDPAddr{Port: 1}} {
		if ip, port := TCPEndpoint(unknown); ip.IsValid() || port != 0 {
			t.Errorf("TCPEndpoint(%v) = %v, %d; want nothing", unknown, ip, port)
		}
	}
}
