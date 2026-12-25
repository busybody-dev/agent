package decoy

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/busybody-dev/agent/internal/protocol"
)

const (
	// partialAfter is how long a connection can stay open before it's reported as a partial hit.
	partialAfter = 2 * time.Second
	// maxDuration is how long a connection can stay open before it's closed.
	maxDuration = 60 * time.Second
	// maxConns is how many connections can be open at once. More are reported, then closed straight away.
	maxConns = 256
)

// TCP is an open TCP port that records what each connection sends. Decoy types build on it, so that they
// all share the same limits.
type TCP struct {
	kind     string
	listener net.Listener
	talk     func(io.ReadWriter)
}

var _ Decoy = (*TCP)(nil)

// ListenTCP opens the port on every address of the machine. The kind is the decoy type shown in hits.
//
// Each connection is handed to talk, and closed and reported once talk returns. Everything talk reads is
// recorded. Reads and writes fail when the connection reaches a limit, so talk only has to stop at the first
// error. Several run at once.
func ListenTCP(kind string, port uint16, talk func(io.ReadWriter)) (*TCP, error) {
	listener, err := net.Listen("tcp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	return &TCP{kind: kind, listener: listener, talk: talk}, nil
}

// Port returns the open port.
func (d *TCP) Port() uint16 {
	_, port := TCPEndpoint(d.listener.Addr())
	return port
}

// Serve implements Decoy.
func (d *TCP) Serve(ctx context.Context, report func(protocol.Hit)) error {
	stop := context.AfterFunc(ctx, func() { _ = d.listener.Close() })
	defer stop()
	var open sync.WaitGroup
	defer open.Wait()

	slots := make(chan struct{}, maxConns)
	var retry Retry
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
			retry.Wait(ctx)
			continue
		}
		retry.Reset()

		c := newConnection(d.kind, conn, report)
		select {
		case slots <- struct{}{}:
			open.Go(func() {
				defer func() { <-slots }()
				defer c.finish()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				d.talk(c)
			})
		default:
			c.finish()
		}
	}
}

// connection records one connection. It implements io.ReadWriter.
type connection struct {
	conn     net.Conn
	report   func(protocol.Hit)
	started  time.Time
	hit      protocol.Hit
	received int
	captured []byte
	// partial is true once the connection has been reported as a partial hit.
	partial bool
}

func newConnection(kind string, conn net.Conn, report func(protocol.Hit)) *connection {
	c := &connection{conn: conn, report: report, started: time.Now()}
	c.hit = protocol.NewHit(c.started)
	c.hit.Via = protocol.Listener
	c.hit.Source.IP, c.hit.Source.Port = TCPEndpoint(conn.RemoteAddr())
	c.hit.Dest.IP, c.hit.Dest.Port = TCPEndpoint(conn.LocalAddr())
	c.hit.Dest.Proto = "tcp"
	c.hit.Decoy = &protocol.Decoy{Type: kind, Port: c.hit.Dest.Port}
	_ = conn.SetReadDeadline(c.started.Add(partialAfter))
	_ = conn.SetWriteDeadline(c.started.Add(maxDuration))
	return c
}

// Read records what it reads. It returns io.EOF once the client has sent more than a hit can hold.
func (c *connection) Read(p []byte) (int, error) {
	if c.received > protocol.MaxCapture {
		return 0, io.EOF
	}
	n, err := c.conn.Read(p)
	if !c.partial && errors.Is(err, os.ErrDeadlineExceeded) {
		c.partial = true
		c.send(true)
		_ = c.conn.SetReadDeadline(c.started.Add(maxDuration))
		return c.Read(p)
	}
	c.received += n
	c.captured = append(c.captured, p[:min(n, protocol.MaxCapture-len(c.captured))]...)
	return n, err
}

func (c *connection) Write(p []byte) (int, error) { return c.conn.Write(p) }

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
