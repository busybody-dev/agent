package packet

import (
	"runtime"
	"syscall"
	"unsafe"
)

// netRaw is the bit of the NET_RAW capability.
const netRaw = 1 << 13

// capabilities are those of one thread. Linux splits them into two parts of 32 bits. NET_RAW is in the first.
type capabilities [2]struct{ effective, permitted, inheritable uint32 }

// withNetRaw calls open with NET_RAW switched on, if the agent may use it, and switches it off again. In the
// image, the agent isn't root. Its binary is marked so that it may use NET_RAW, but that's off until the agent
// asks for it. If it were on from the start, the agent couldn't start at all where NET_RAW isn't allowed.
func withNetRaw(open func()) {
	// Capabilities belong to a thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := capabilities{}
	before.call(syscall.SYS_CAPGET)
	raised := before
	raised[0].effective |= before[0].permitted & netRaw
	raised.call(syscall.SYS_CAPSET)
	defer before.call(syscall.SYS_CAPSET)
	open()
}

// call gets or sets the capabilities of this thread. It ignores errors: without NET_RAW, opening the sockets
// fails, and that's reported.
func (c *capabilities) call(trap uintptr) {
	header := struct {
		version uint32
		pid     int32 // 0 is this thread.
	}{version: 0x20080522}
	_, _, _ = syscall.RawSyscall(trap, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(c)), 0)
}
