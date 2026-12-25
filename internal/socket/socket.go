package socket

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

// Info is what Linux says about a packet, next to its contents. A field is zero if it's unknown.
type Info struct {
	// Dest is the address in the packet. A socket receives for every address of the machine, so there is no
	// other way to know.
	Dest netip.Addr
	// Interface is the number of the network interface it came in on.
	Interface int
	// HopLimit is the TTL of an IPv6 packet.
	HopLimit uint8
}

// RequestInfo makes the socket supply an Info with every packet. ipv6 is true for an IPv6 socket, even if it
// receives IPv4 too.
func RequestInfo(socket syscall.RawConn, ipv6 bool) error {
	if !ipv6 {
		return setInt(socket, syscall.IPPROTO_IP, syscall.IP_PKTINFO, 1)
	}
	return errors.Join(setInt(socket, syscall.IPPROTO_IPV6, syscall.IPV6_RECVPKTINFO, 1),
		setInt(socket, syscall.IPPROTO_IPV6, syscall.IPV6_RECVHOPLIMIT, 1))
}

// SetBuffer asks for a buffer of this many bytes for packets that weren't read yet. Linux has a limit of its
// own, and applies that if it's lower.
func SetBuffer(socket syscall.RawConn, size int) error {
	return setInt(socket, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size)
}

func setInt(socket syscall.RawConn, level, option, value int) error {
	var optionErr error
	err := socket.Control(func(fd uintptr) {
		optionErr = os.NewSyscallError("setsockopt", syscall.SetsockoptInt(int(fd), level, option, value))
	})
	return errors.Join(err, optionErr)
}

// InfoSize is the size of the buffer that ParseInfo needs.
var InfoSize = syscall.CmsgSpace(syscall.SizeofInet6Pktinfo) + syscall.CmsgSpace(4)

// ParseInfo reads the control message that came with a packet.
func ParseInfo(control []byte) Info {
	var info Info
	messages, _ := syscall.ParseSocketControlMessage(control)
	for _, m := range messages {
		kind := [2]int32{m.Header.Level, m.Header.Type}
		switch {
		case kind == [2]int32{syscall.IPPROTO_IP, syscall.IP_PKTINFO} && len(m.Data) >= syscall.SizeofInet4Pktinfo:
			// struct in_pktinfo: the interface, the local address, then the address in the packet.
			info.Interface = int(binary.NativeEndian.Uint32(m.Data))
			info.Dest = netip.AddrFrom4([4]byte(m.Data[8:12]))
		case kind == [2]int32{syscall.IPPROTO_IPV6, syscall.IPV6_PKTINFO} && len(m.Data) >= syscall.SizeofInet6Pktinfo:
			// struct in6_pktinfo: the address in the packet, then the interface.
			info.Dest = netip.AddrFrom16([16]byte(m.Data[:16])).Unmap()
			info.Interface = int(binary.NativeEndian.Uint32(m.Data[16:]))
		case kind == [2]int32{syscall.IPPROTO_IPV6, syscall.IPV6_HOPLIMIT} && len(m.Data) >= 4:
			info.HopLimit = uint8(binary.NativeEndian.Uint32(m.Data))
		}
	}
	return info
}

// Dropped returns how many packets were lost since the socket was opened. Linux keeps a limited number for
// each socket until they're read. It drops the rest, and counts them for each socket separately. While that
// limit is reached, newer versions also count packets that the filter wouldn't have let through.
func Dropped(conn syscall.Conn) (int, error) {
	socket, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	// The kernel fills in struct sk_meminfo, an array of numbers. The last one needed here is SK_MEMINFO_DROPS.
	const soMeminfo, drops = 55, 8
	var info [drops + 1]uint32
	size := uint32(unsafe.Sizeof(info))
	err = call(socket, syscall.SYS_GETSOCKOPT, soMeminfo, unsafe.Pointer(&info), uintptr(unsafe.Pointer(&size)))
	return int(info[drops]), err
}

// SetFilter lets only the packets through that the filter wants. Linux runs the filter, so the others cost
// almost nothing. It's a program in the classic BPF language.
func SetFilter(socket syscall.RawConn, filter []syscall.SockFilter) error {
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: unsafe.SliceData(filter)}
	return call(socket, syscall.SYS_SETSOCKOPT, syscall.SO_ATTACH_FILTER, unsafe.Pointer(&program), unsafe.Sizeof(program))
}

// call gets or sets a socket option that the syscall package has no function for.
func call(socket syscall.RawConn, trap, option uintptr, value unsafe.Pointer, size uintptr) error {
	var errno syscall.Errno
	err := socket.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(trap, fd, syscall.SOL_SOCKET, option, uintptr(value), size, 0)
	})
	if err == nil && errno != 0 {
		err = os.NewSyscallError("socket option", errno)
	}
	return err
}
