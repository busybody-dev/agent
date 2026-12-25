package decoy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/busybody-dev/agent/internal/protocol"
)

// Decoy is one open decoy port.
type Decoy interface {
	// Serve reports hits until ctx is done. It then closes the port and every connection, reports what they
	// had sent, and returns nil. It returns an error only if the port stops working before that. It calls
	// report from several goroutines at once, and report must not block.
	//
	// It calls trouble with the reason when the port is still open but nothing that arrives there can be read, for
	// example because the machine is out of file handles. It keeps trying, and calls trouble with nil when it works
	// again. It never makes two of those calls at once.
	Serve(ctx context.Context, report func(protocol.Hit), trouble func(error)) error

	// Dropped returns how many hits were lost since the start, because they arrived faster than the decoy
	// could read them. It's an error if the operating system can't say.
	Dropped() (int, error)
}

// Reason says in a few words why a port couldn't be opened, for the heartbeat.
func Reason(err error) string {
	var errno syscall.Errno
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return "address in use"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return err.Error()
}

// PlainIP returns an address as a hit shows it. IPv4 is always shown as IPv4, even when it arrives on an
// IPv6 socket, and the name of the network interface is left out.
func PlainIP(ip netip.Addr) netip.Addr { return ip.Unmap().WithZone("") }

// TCPEndpoint returns the address and port of one end of a TCP connection.
func TCPEndpoint(addr net.Addr) (netip.Addr, uint16) {
	tcp, _ := addr.(*net.TCPAddr)
	ap := tcp.AddrPort()
	return PlainIP(ap.Addr()), ap.Port()
}
