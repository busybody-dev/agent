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
	Serve(ctx context.Context, report func(protocol.Hit)) error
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

// TCPEndpoint returns the address and port of one end of a TCP connection. IPv4 addresses are always
// returned as IPv4, even when they arrive on an IPv6 socket.
func TCPEndpoint(addr net.Addr) (netip.Addr, uint16) {
	tcp, _ := addr.(*net.TCPAddr)
	ap := tcp.AddrPort()
	return ap.Addr().Unmap().WithZone(""), ap.Port()
}
