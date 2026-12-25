package udpdecoy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
	"github.com/busybody-dev/agent/internal/socket"
)

// Decoy is an open UDP port that records every datagram and never sends anything.
type Decoy struct {
	conn packetConn
	port uint16
}

var _ decoy.Decoy = (*Decoy)(nil)

// packetConn is the part of net.UDPConn a decoy uses. It has no way to send, so a decoy can't reply.
type packetConn interface {
	ReadMsgUDPAddrPort(data, control []byte) (n, controlN, flags int, from netip.AddrPort, err error)
	SyscallConn() (syscall.RawConn, error)
	Close() error
}

// Listen opens the port on every address of the machine.
func Listen(port uint16) (*Decoy, error) {
	config := net.ListenConfig{Control: func(network, _ string, c syscall.RawConn) error {
		return socket.RequestInfo(c, network == "udp6")
	}}
	conn, err := config.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	udp := conn.(*net.UDPConn)
	return &Decoy{conn: udp, port: udp.LocalAddr().(*net.UDPAddr).AddrPort().Port()}, nil
}

// Serve implements decoy.Decoy.
func (d *Decoy) Serve(ctx context.Context, report func(protocol.Hit), trouble func(error)) error {
	stop := context.AfterFunc(ctx, func() { _ = d.conn.Close() })
	defer stop()

	// A UDP datagram is always smaller than this, so it's never cut short.
	data := make([]byte, protocol.MaxCapture)
	control := make([]byte, socket.InfoSize)
	retry := decoy.Retry{Trouble: trouble}
	for {
		n, controlN, _, from, err := d.conn.ReadMsgUDPAddrPort(data, control)
		switch {
		case err == nil:
			retry.Reset()
			report(d.hit(from, socket.ParseInfo(control[:controlN]).Dest, data[:n]))
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			retry.Wait(ctx, err)
		}
	}
}

// Dropped implements decoy.Decoy. The operating system keeps a limited number of datagrams for each port until
// the decoy reads them. It drops the rest, and counts them for each port separately.
func (d *Decoy) Dropped() (int, error) { return socket.Dropped(d.conn) }

func (d *Decoy) hit(from netip.AddrPort, to netip.Addr, data []byte) protocol.Hit {
	hit := protocol.NewHit(time.Now())
	hit.Via = protocol.Listener
	hit.Decoy = &protocol.Decoy{Type: "udp", Port: d.port}
	// UDP has no handshake, so anyone can fake the source address.
	hit.Source = protocol.Source{IP: decoy.PlainIP(from.Addr()), Port: from.Port(), Claimed: true}
	hit.Dest = protocol.Dest{IP: to, Port: d.port, Proto: protocol.UDP}
	// Copied, because the next datagram overwrites data.
	hit.Detail = protocol.Capture{BytesIn: len(data), Bytes: bytes.Clone(data)}
	return hit
}
