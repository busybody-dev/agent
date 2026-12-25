package tcpdecoy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

// The limits are tested in the decoy package.

func TestRecordsWithoutReplying(t *testing.T) {
	d, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	hits := make(chan protocol.Hit, 10)
	go func() { _ = d.Serve(t.Context(), func(h protocol.Hit) { hits <- h }, func(error) {}) }()

	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(d.Port())}
	conn, err := net.DialTCP("tcp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	const sent = "GET / HTTP/1.1\r\n\r\n"
	if _, err := io.WriteString(conn, sent); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); len(got) != 0 || err != nil {
		t.Errorf("the decoy sent %q, %v; want nothing", got, err)
	}

	select {
	case hit := <-hits:
		if *hit.Decoy != (protocol.Decoy{Type: "tcp", Port: d.Port()}) {
			t.Errorf("wrong decoy: %+v", *hit.Decoy)
		}
		if got := hit.Detail.(protocol.Capture).Bytes; string(got) != sent {
			t.Errorf("captured %q, want %q", got, sent)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no hit")
	}
}

func TestListenOnATakenPort(t *testing.T) {
	taken, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	defer func() { _ = taken.Serve(ctx, nil, nil) }()
	if _, err := Listen(taken.Port()); err == nil || decoy.Reason(err) != "address in use" {
		t.Errorf("Listen() = %v, want address in use", err)
	}
}
