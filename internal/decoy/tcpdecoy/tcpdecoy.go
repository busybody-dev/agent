package tcpdecoy

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

const (
	// partialAfter is how long a connection can stay open before it's reported as a partial hit.
	partialAfter = 2 * time.Second
	// maxDuration is how long a connection can stay open before it's closed.
	maxDuration = 60 * time.Second
	// maxConns is how many connections can be open at once. More are reported, then closed straight away.
	maxConns = 256
	// maxRetryDelay is the longest wait after a failure to accept a connection.
	maxRetryDelay = time.Second
)

// Decoy is an open TCP port that accepts every connection and never sends anything.
type Decoy struct {
	listener net.Listener
}

var _ decoy.Decoy = (*Decoy)(nil)

// Listen opens the port on every address of the machine.
func Listen(port uint16) (*Decoy, error) {
	listener, err := net.Listen("tcp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	return &Decoy{listener: listener}, nil
}

// Serve implements decoy.Decoy.
func (d *Decoy) Serve(ctx context.Context, report func(protocol.Hit)) error {
	stop := context.AfterFunc(ctx, func() { _ = d.listener.Close() })
	defer stop()
	var open sync.WaitGroup
	defer open.Wait()

	slots := make(chan struct{}, maxConns)
	var delay time.Duration
	for {
		conn, err := d.listener.Accept()
		switch {
		case err == nil:
			// Report it even if the decoy is stopping. The next Accept fails, because the port is closed.
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		default:
			// This passes, for example when the machine is out of file handles. Keep the decoy alive.
			delay = min(max(2*delay, 5*time.Millisecond), maxRetryDelay)
			wait(ctx, delay)
			continue
		}
		delay = 0

		c := newConnection(conn, report)
		select {
		case slots <- struct{}{}:
			open.Go(func() {
				defer func() { <-slots }()
				c.record(ctx)
			})
		default:
			c.finish()
		}
	}
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// connection records one connection.
type connection struct {
	conn     net.Conn
	report   func(protocol.Hit)
	started  time.Time
	hit      protocol.Hit
	received int
	captured []byte
}

func newConnection(conn net.Conn, report func(protocol.Hit)) *connection {
	c := &connection{conn: conn, report: report, started: time.Now()}
	c.hit = protocol.NewHit(c.started)
	c.hit.Via = protocol.Listener
	c.hit.Source.IP, c.hit.Source.Port = decoy.TCPEndpoint(conn.RemoteAddr())
	c.hit.Dest.IP, c.hit.Dest.Port = decoy.TCPEndpoint(conn.LocalAddr())
	c.hit.Dest.Proto = "tcp"
	c.hit.Decoy = &protocol.Decoy{Type: "tcp", Port: c.hit.Dest.Port}
	return c
}

// record reads until the client is done, sends too much or runs out of time. Then it reports the hit.
func (c *connection) record(ctx context.Context) {
	defer c.finish()
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()

	_ = c.conn.SetReadDeadline(c.started.Add(partialAfter))
	if !errors.Is(c.read(), os.ErrDeadlineExceeded) {
		return
	}
	c.send(true)
	_ = c.conn.SetReadDeadline(c.started.Add(maxDuration))
	_ = c.read()
}

// read captures what the client sends. It returns nil once the client has sent more than a hit can hold.
func (c *connection) read() error {
	buf := make([]byte, 4<<10)
	for c.received <= protocol.MaxCapture {
		n, err := c.conn.Read(buf)
		c.received += n
		c.captured = append(c.captured, buf[:min(n, protocol.MaxCapture-len(c.captured))]...)
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *connection) finish() {
	_ = c.conn.Close()
	c.send(false)
}

func (c *connection) send(partial bool) {
	duration := time.Since(c.started).Milliseconds()
	hit := c.hit
	hit.Detail = protocol.Capture{
		BytesIn:    c.received,
		Truncated:  c.received > len(c.captured),
		DurationMS: &duration,
		Partial:    partial,
		// Clipped, so nothing added later can change a hit that's already reported.
		Bytes: slices.Clip(c.captured),
	}
	c.report(hit)
}
