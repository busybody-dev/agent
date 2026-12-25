package udpdecoy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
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
	config := net.ListenConfig{Control: requestDestination}
	conn, err := config.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	udp := conn.(*net.UDPConn)
	return &Decoy{conn: udp, port: udp.LocalAddr().(*net.UDPAddr).AddrPort().Port()}, nil
}

// Serve implements decoy.Decoy.
func (d *Decoy) Serve(ctx context.Context, report func(protocol.Hit)) error {
	stop := context.AfterFunc(ctx, func() { _ = d.conn.Close() })
	defer stop()

	// A UDP datagram is always smaller than this, so it's never cut short.
	data := make([]byte, protocol.MaxCapture)
	control := make([]byte, syscall.CmsgSpace(syscall.SizeofInet6Pktinfo))
	var retry decoy.Retry
	for {
		n, controlN, _, from, err := d.conn.ReadMsgUDPAddrPort(data, control)
		switch {
		case err == nil:
			retry.Reset()
			report(d.hit(from, destination(control[:controlN]), data[:n]))
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			retry.Wait(ctx)
		}
	}
}

// Dropped implements decoy.Decoy. The operating system keeps a limited number of datagrams for each port until
// the decoy reads them. It drops the rest, and counts them for each port separately.
func (d *Decoy) Dropped() (int, error) {
	socket, err := d.conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	// The kernel fills in struct sk_meminfo, an array of numbers. The last one needed here is SK_MEMINFO_DROPS.
	const soMeminfo, drops = 55, 8
	var info [drops + 1]uint32
	size := uint32(unsafe.Sizeof(info))
	var errno syscall.Errno
	err = socket.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, soMeminfo,
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err == nil && errno != 0 {
		err = os.NewSyscallError("getsockopt", errno)
	}
	return int(info[drops]), err
}

func (d *Decoy) hit(from netip.AddrPort, to netip.Addr, data []byte) protocol.Hit {
	hit := protocol.NewHit(time.Now())
	hit.Via = protocol.Listener
	hit.Decoy = &protocol.Decoy{Type: "udp", Port: d.port}
	// UDP has no handshake, so anyone can fake the source address.
	hit.Source = protocol.Source{IP: decoy.PlainIP(from.Addr()), Port: from.Port(), Claimed: true}
	hit.Dest = protocol.Dest{IP: to, Port: d.port, Proto: "udp"}
	// Copied, because the next datagram overwrites data.
	hit.Detail = protocol.Capture{BytesIn: len(data), Bytes: bytes.Clone(data)}
	return hit
}

// requestDestination asks the operating system to say which address each datagram was sent to. One socket
// receives for every address of the machine, so there is no other way to know.
func requestDestination(network, _ string, socket syscall.RawConn) error {
	level, option := syscall.IPPROTO_IP, syscall.IP_PKTINFO
	if network == "udp6" {
		// This covers IPv4 too, because an IPv6 socket also receives IPv4.
		level, option = syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO
	}
	var optionErr error
	err := socket.Control(func(fd uintptr) {
		optionErr = os.NewSyscallError("setsockopt", syscall.SetsockoptInt(int(fd), level, option, 1))
	})
	return errors.Join(err, optionErr)
}

// destination returns the address a datagram was sent to, from what the operating system says about it. It
// returns the zero Addr if that's missing.
func destination(control []byte) netip.Addr {
	messages, _ := syscall.ParseSocketControlMessage(control)
	for _, m := range messages {
		switch {
		case m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_PKTINFO &&
			len(m.Data) >= syscall.SizeofInet4Pktinfo:
			// struct in_pktinfo: the interface, the local address, then the address in the datagram.
			return netip.AddrFrom4([4]byte(m.Data[8:12]))
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_PKTINFO &&
			len(m.Data) >= syscall.SizeofInet6Pktinfo:
			// struct in6_pktinfo: the address in the datagram, then the interface.
			return decoy.PlainIP(netip.AddrFrom16([16]byte(m.Data[:16])))
		}
	}
	return netip.Addr{}
}
