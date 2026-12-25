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
	// MaxConns is how many connections a decoy can have open at once. More are reported, then closed straight away.
	MaxConns = 256
)

// TCP is an open TCP port that records what each connection sends. Decoy types build on it, so that they
// all share the same limits.
type TCP struct {
	kind     string
	listener net.Listener
	talk     func(*Conn)
	// Limit is how many connections can be open at once. It's MaxConns, unless it's set to less before Serve.
	Limit int
}

var _ Decoy = (*TCP)(nil)

// ListenTCP opens the port on every address of the machine. The kind is the decoy type shown in hits.
//
// Each connection is handed to talk, and closed and reported once talk returns. Everything talk reads is
// recorded. Reads and writes fail when the connection reaches a limit, so talk only has to stop at the first
// error. Several run at once.
func ListenTCP(kind string, port uint16, talk func(*Conn)) (*TCP, error) {
	listener, err := net.Listen("tcp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	return &TCP{kind: kind, listener: listener, talk: talk, Limit: MaxConns}, nil
}

// Port returns the open port.
func (d *TCP) Port() uint16 {
	_, port := TCPEndpoint(d.listener.Addr())
	return port
}

// Serve implements Decoy.
func (d *TCP) Serve(ctx context.Context, report func(protocol.Hit), trouble func(error)) error {
	stop := context.AfterFunc(ctx, func() { _ = d.listener.Close() })
	defer stop()
	var open sync.WaitGroup
	defer open.Wait()

	slots := make(chan struct{}, d.Limit)
	retry := Retry{Trouble: trouble}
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
			retry.Wait(ctx, err)
			continue
		}
		retry.Reset()

		c := newConn(d.kind, conn, report)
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

// Dropped implements Decoy. TCP waits for the decoy, so nothing is lost.
func (d *TCP) Dropped() (int, error) { return 0, nil }

// Conn is a connection to a decoy. Everything read from it is recorded. It's safe to use from several
// goroutines at once.
type Conn struct {
	net.Conn
	report  func(protocol.Hit)
	started time.Time
	hit     protocol.Hit

	mu       sync.Mutex
	received int
	captured []byte
	login    *protocol.Login
	late     bool // It has been open for longer than partialAfter.
	partial  bool // It has been reported as a partial hit.
	attempts bool // At least one login attempt has been reported as its own hit.
	finished bool // Nothing more may be reported.
}

func newConn(kind string, conn net.Conn, report func(protocol.Hit)) *Conn {
	c := &Conn{Conn: conn, report: report, started: time.Now()}
	c.hit = protocol.NewHit(c.started)
	c.hit.Via = protocol.Listener
	c.hit.Source.IP, c.hit.Source.Port = TCPEndpoint(conn.RemoteAddr())
	c.hit.Dest.IP, c.hit.Dest.Port = TCPEndpoint(conn.LocalAddr())
	c.hit.Dest.Proto = protocol.TCP
	c.hit.Decoy = &protocol.Decoy{Type: kind, Port: c.hit.Dest.Port}
	_ = conn.SetReadDeadline(c.started.Add(partialAfter))
	_ = conn.SetWriteDeadline(c.started.Add(maxDuration))
	return c
}

// Read records what it reads. It returns io.EOF once the client has sent more than a hit can hold.
func (c *Conn) Read(p []byte) (int, error) {
	if c.full() {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) && c.stillOpen() {
		return c.Read(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.received += n
	c.captured = append(c.captured, p[:min(n, protocol.MaxCapture-len(c.captured))]...)
	return n, err
}

func (c *Conn) full() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.received > protocol.MaxCapture
}

// stillOpen handles the first deadline, when the connection has been open long enough to report. It returns
// false at the second one, when the connection has to close.
func (c *Conn) stillOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.late || c.finished {
		return false
	}
	c.late = true
	_ = c.SetReadDeadline(c.started.Add(maxDuration))
	if !c.attempts {
		c.partial = true
		c.send()
	}
	return true
}

// AttachLogin adds a login to the hit for the connection. Use it when the captured bytes hold the login.
func (c *Conn) AttachLogin(login protocol.Login) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.login = &login
}

// ReportLogin reports a login attempt straight away, as its own hit. The connection then only gets a hit of
// its own if it was already reported as a partial one.
func (c *Conn) ReportLogin(login protocol.Login) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished {
		return
	}
	c.attempts = true
	hit := protocol.NewHit(time.Now())
	hit.Via, hit.Decoy, hit.Source, hit.Dest = c.hit.Via, c.hit.Decoy, c.hit.Source, c.hit.Dest
	hit.Detail = protocol.Attempt{Login: login}
	c.report(hit)
}

func (c *Conn) finish() {
	_ = c.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finished = true
	if c.partial || !c.attempts {
		c.partial = false
		c.send()
	}
}

// send reports the connection as it is now. The caller holds the lock.
func (c *Conn) send() {
	duration := time.Since(c.started).Milliseconds()
	hit := c.hit
	hit.Detail = protocol.Capture{
		BytesIn:    c.received,
		Truncated:  c.received > len(c.captured),
		DurationMS: &duration,
		Partial:    c.partial,
		// Clipped, so nothing added later can change a hit that's already reported.
		Bytes: slices.Clip(c.captured),
		Login: c.login,
	}
	c.report(hit)
}
