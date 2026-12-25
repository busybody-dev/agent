package packet

import (
	"errors"
	"io/fs"
	"runtime"
	"syscall"
	"testing"
)

// current returns the capabilities of this thread.
func current() capabilities {
	var c capabilities
	c.call(syscall.SYS_CAPGET)
	return c
}

// In the image, NET_RAW is allowed but switched off. Open must switch it on, and off again when it's done.
func TestSwitchesNetRawOn(t *testing.T) {
	runtime.LockOSThread() // Never unlocked, so that no other test gets this thread.
	off := current()
	allowed := off[0].permitted&netRaw != 0
	off[0].effective &^= netRaw
	off.call(syscall.SYS_CAPSET)
	if current() != off {
		t.Fatal("NET_RAW can't be switched off for the test")
	}
	if _, err := open(loopback, listen, []Kind{{IPv4: Match{Network: "ip4:6"}, IPv6: Match{Network: "ip6:6"}}}); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("with NET_RAW switched off: err = %v, want a permission error", err)
	}

	m, err := Open(Kind{IPv4: Match{Network: "ip4:6"}, IPv6: Match{Network: "ip6:6"}})
	if allowed && err != nil {
		t.Errorf("NET_RAW is allowed, but Open() = %v", err)
	}
	if !allowed && !errors.Is(err, fs.ErrPermission) {
		t.Errorf("NET_RAW isn't allowed, but Open() = %v", err)
	}
	if m != nil {
		m.close()
	}
	if current() != off {
		t.Error("NET_RAW is still on after Open")
	}
}
