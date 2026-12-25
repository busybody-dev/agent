package decoy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/busybody-dev/agent/internal/protocol"
)

// readAll is what a decoy that never replies does with a connection.
func readAll(conn *Conn) { _, _ = io.Copy(io.Discard, conn) }

// These tests use real connections over loopback.

// start opens a decoy on a free port. stop shuts it down and returns what Serve returned.
func start(t *testing.T) (port string, hits chan protocol.Hit, stop func() error) {
	t.Helper()
	d, err := ListenTCP("test", 0, readAll)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hits = make(chan protocol.Hit, 1000)
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, func(h protocol.Hit) { hits <- h }, func(error) {}) }()
	return strconv.Itoa(int(d.Port())), hits, func() error {
		cancel()
		return <-done
	}
}

func dial(t *testing.T, host, port string) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*net.TCPConn)
}

func next(t *testing.T, hits chan protocol.Hit) (protocol.Hit, protocol.Capture) {
	t.Helper()
	select {
	case h := <-hits:
		return h, h.Detail.(protocol.Capture)
	case <-time.After(10 * time.Second):
		t.Fatal("no hit")
		panic("unreachable")
	}
}

func TestRecordsAConnection(t *testing.T) {
	port, hits, stop := start(t)
	conn := dial(t, "127.0.0.1", port)
	sent := []byte("\x00\xffhello\r\n")
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The decoy closes the connection without ever sending anything.
	if got, err := io.ReadAll(conn); len(got) != 0 || err != nil {
		t.Errorf("the decoy sent %q, %v; want nothing", got, err)
	}

	hit, capture := next(t, hits)
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	if hit.Via != protocol.Listener || *hit.Decoy != (protocol.Decoy{Type: "test", Port: remote.Port()}) ||
		hit.Source != (protocol.Source{IP: local.Addr(), Port: local.Port(), Claimed: false}) ||
		hit.Dest != (protocol.Dest{IP: remote.Addr(), Port: remote.Port(), Proto: "tcp"}) {
		t.Errorf("wrong hit: %+v, decoy %+v", hit, *hit.Decoy)
	}
	if !bytes.Equal(capture.Bytes, sent) || capture.BytesIn != len(sent) || capture.Truncated || capture.Partial ||
		capture.DurationMS == nil {
		t.Errorf("wrong capture: %+v", capture)
	}
	if err := stop(); err != nil {
		t.Errorf("Serve() = %v", err)
	}
	if len(hits) != 0 {
		t.Errorf("%d more hits, want one per connection", len(hits))
	}
}

func TestRecordsIPv6(t *testing.T) {
	port, hits, stop := start(t)
	conn, err := net.Dial("tcp", net.JoinHostPort("::1", port))
	if err != nil {
		// GitHub Actions sets CI. A skipped test looks like a passing one there, so fail instead.
		if os.Getenv("CI") != "" {
			t.Fatal("the pipeline must test IPv6:", err)
		}
		t.Skip("this machine has no IPv6:", err)
	}
	_ = conn.Close()
	if hit, _ := next(t, hits); hit.Source.IP.String() != "::1" {
		t.Errorf("source = %v, want ::1", hit.Source.IP)
	}
	_ = stop()
}

func TestRecordsAConnectionThatSendsNothing(t *testing.T) {
	port, hits, stop := start(t)
	for name, hangUp := range map[string]func(*net.TCPConn) error{
		"closed": (*net.TCPConn).Close,
		// Port scanners reset the connection as soon as it's open.
		"reset": func(c *net.TCPConn) error { return errors.Join(c.SetLinger(0), c.Close()) },
	} {
		conn := dial(t, "127.0.0.1", port)
		local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		if err := hangUp(conn); err != nil {
			t.Fatal(err)
		}
		hit, capture := next(t, hits)
		if hit.Source.IP != local.Addr() || hit.Source.Port != local.Port() || hit.Dest.Port == 0 {
			t.Errorf("%s: wrong hit: %+v", name, hit)
		}
		if capture.BytesIn != 0 || capture.Bytes != nil || capture.Truncated || capture.Partial {
			t.Errorf("%s: wrong capture: %+v", name, capture)
		}
	}
	_ = stop()
}

func TestStoppingReportsOpenConnections(t *testing.T) {
	port, hits, stop := start(t)
	conn := dial(t, "127.0.0.1", port)
	// The decoy accepts connections in order. So once it has reported a later one, it has this one too.
	_ = dial(t, "127.0.0.1", port).Close()
	next(t, hits)
	if err := stop(); err != nil {
		t.Errorf("Serve() = %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the connection is still open: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("%d hits, want 1", len(hits))
	}
	if hit, _ := next(t, hits); int(hit.Source.Port) != conn.LocalAddr().(*net.TCPAddr).Port {
		t.Errorf("wrong hit: %+v", hit)
	}
	if _, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port)); err == nil {
		t.Error("the port is still open")
	}
}

func TestListenOnATakenPort(t *testing.T) {
	taken, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	port := taken.Addr().(*net.TCPAddr).AddrPort().Port()
	if _, err := ListenTCP("test", port, readAll); err == nil || Reason(err) != "address in use" {
		t.Errorf("ListenTCP() = %v, want address in use", err)
	}
}

// The tests below use fake connections and a fake clock, so limits can be checked to the millisecond.

// fakeListener hands out the connections and errors put in its queue.
type fakeListener struct {
	queue  chan any
	closed chan struct{}
	once   sync.Once
	// beforeAccept runs just before a connection is handed out, if set.
	beforeAccept func()
}

func newFakeListener() *fakeListener {
	return &fakeListener{queue: make(chan any), closed: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case v := <-l.queue:
		if err, ok := v.(error); ok {
			return nil, err
		}
		if l.beforeAccept != nil {
			l.beforeAccept()
		}
		return v.(net.Conn), nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return nil }

func (l *fakeListener) connect() net.Conn {
	client, server := net.Pipe()
	l.queue <- server
	return client
}

// reportTime is how long the tests take to handle a complete hit, so that anything not waiting for it shows.
const reportTime = time.Millisecond

// record is a hit and when it was reported, counted from the start of the test.
type record struct {
	after time.Duration
	id    string
	// login is set for a login attempt, and Capture for a connection.
	login *protocol.Login
	protocol.Capture
}

// result is what a decoy did.
type result struct {
	records []record
	// troubles are what Serve said about failures that last.
	troubles []error
	// err is what Serve returned, and stopping is how long it took to return once it was told to stop.
	err      error
	stopping time.Duration
}

// serve runs test against a decoy on a fake clock, then stops it.
func serve(t *testing.T, test func(t *testing.T, l *fakeListener, cancel func())) (got result) {
	t.Helper()
	return serveTalk(t, readAll, test)
}

// serveTalk is serve for a decoy that does something else with its connections.
func serveTalk(t *testing.T, talk func(*Conn), test func(t *testing.T, l *fakeListener, cancel func())) (got result) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		l := newFakeListener()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var mu sync.Mutex
		done := make(chan error, 1)
		go func() {
			done <- (&TCP{kind: "test", listener: l, talk: talk}).Serve(ctx, func(h protocol.Hit) {
				r := record{after: time.Since(begin), id: h.ID}
				switch detail := h.Detail.(type) {
				case protocol.Capture:
					r.Capture = detail
				case protocol.Attempt:
					r.login = &detail.Login
				}
				if r.login == nil && !r.Partial {
					// Only at the end, because the fake clock stops while a connection waits for this.
					time.Sleep(reportTime)
				}
				mu.Lock()
				defer mu.Unlock()
				got.records = append(got.records, r)
			}, func(err error) { got.troubles = append(got.troubles, err) })
		}()
		test(t, l, cancel)
		stopAt := time.Now()
		cancel()
		got.err = <-done
		got.stopping = time.Since(stopAt)
		mu.Lock()
		reported := len(got.records)
		mu.Unlock()
		synctest.Wait()
		time.Sleep(maxDuration)
		if late := len(got.records) - reported; late != 0 {
			t.Errorf("%d hits were reported after Serve returned", late)
		}
	})
	return got
}

func send(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Errorf("the decoy stopped reading: %v", err)
	}
}

func TestLongConnection(t *testing.T) {
	records := serve(t, func(t *testing.T, l *fakeListener, _ func()) {
		conn := l.connect()
		send(t, conn, []byte("early "))
		time.Sleep(30 * time.Second)
		send(t, conn, []byte("late"))
		time.Sleep(40 * time.Second)
		if _, err := conn.Write([]byte("too late")); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("the connection is still open after the limit: %v", err)
		}
	}).records
	if len(records) != 2 {
		t.Fatalf("%d hits, want a partial and a complete one: %+v", len(records), records)
	}
	partial, full := records[0], records[1]
	if partial.after != partialAfter || !partial.Partial || string(partial.Bytes) != "early " || partial.BytesIn != 6 ||
		*partial.DurationMS != 2000 {
		t.Errorf("wrong partial hit: %+v", partial)
	}
	if full.after != maxDuration || full.Partial || string(full.Bytes) != "early late" || full.BytesIn != 10 ||
		*full.DurationMS != 60000 {
		t.Errorf("wrong complete hit: %+v", full)
	}
	if partial.id != full.id {
		t.Error("the partial and the complete hit have different IDs")
	}
}

// Sending without a pause must not get around the time limits.
func TestSteadyTrickle(t *testing.T) {
	records := serve(t, func(_ *testing.T, l *fakeListener, _ func()) {
		conn := l.connect()
		for {
			if _, err := conn.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}).records
	if len(records) != 2 || records[0].after != partialAfter || records[1].after != maxDuration {
		t.Errorf("got %d hits, want one after 2 s and one after 60 s", len(records))
	}
}

func TestCaptureLimit(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 5000) // 80,000 bytes
	for name, tt := range map[string]struct {
		size      int
		truncated bool
	}{
		"exactly the limit": {protocol.MaxCapture, false},
		"one byte over":     {protocol.MaxCapture + 1, true},
		"far over":          {len(data), true},
	} {
		t.Run(name, func(t *testing.T) {
			records := serve(t, func(_ *testing.T, l *fakeListener, _ func()) {
				conn := l.connect()
				_, _ = conn.Write(data[:tt.size]) // Fails when the decoy hangs up, as it should when far over.
				_ = conn.Close()
			}).records
			if len(records) != 1 {
				t.Fatalf("%d hits, want 1", len(records))
			}
			got := records[0]
			if !bytes.Equal(got.Bytes, data[:protocol.MaxCapture]) || got.Truncated != tt.truncated {
				t.Errorf("captured %d bytes, truncated %v; want %d, %v",
					len(got.Bytes), got.Truncated, protocol.MaxCapture, tt.truncated)
			}
			if got.BytesIn < len(got.Bytes) || got.BytesIn > tt.size || got.Truncated != (got.BytesIn > len(got.Bytes)) {
				t.Errorf("bytes_in = %d with %d captured", got.BytesIn, len(got.Bytes))
			}
		})
	}
}

func TestConnectionLimit(t *testing.T) {
	records := serve(t, func(t *testing.T, l *fakeListener, _ func()) {
		conns := make([]net.Conn, maxConns)
		for i := range conns {
			conns[i] = l.connect()
		}
		extra := l.connect()
		if _, err := extra.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("the connection over the limit got %v, want it closed", err)
		}
		// Once one closes, there is room again.
		_ = conns[0].Close()
		time.Sleep(2 * reportTime)
		send(t, l.connect(), []byte("room"))
	}).records
	if len(records) != maxConns+2 {
		t.Errorf("%d hits, want one for each of %d connections", len(records), maxConns+2)
	}
	if records[0].after != 0 || records[0].BytesIn != 0 || records[0].Partial {
		t.Errorf("wrong hit for the connection over the limit: %+v", records[0])
	}
}

func TestStoppingClosesConnections(t *testing.T) {
	got := serve(t, func(t *testing.T, l *fakeListener, cancel func()) {
		conn := l.connect()
		send(t, conn, []byte("hello"))
		time.Sleep(time.Second)
		cancel()
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("got %v, want the connection closed", err)
		}
	})
	if got.err != nil {
		t.Errorf("Serve() = %v", got.err)
	}
	records := got.records
	if len(records) != 1 || records[0].Partial || string(records[0].Bytes) != "hello" || records[0].after != time.Second {
		t.Errorf("got %+v, want one complete hit with what was sent", records)
	}
}

// A failure to accept, such as running out of file handles, must not stop the decoy or use up the CPU.
func TestAcceptFailures(t *testing.T) {
	var waited time.Duration
	got := serve(t, func(_ *testing.T, l *fakeListener, _ func()) {
		begin := time.Now()
		for range 20 {
			l.queue <- syscall.EMFILE
		}
		conn := l.connect()
		waited = time.Since(begin)
		_ = conn.Close()
		synctest.Wait()
		// After a success, the wait starts small again.
		l.queue <- syscall.EMFILE
		begin = time.Now()
		_ = l.connect().Close()
		if again := time.Since(begin); again != 5*time.Millisecond {
			t.Errorf("waited %v after a success, want 5ms", again)
		}
	})
	if got.err != nil || len(got.records) != 2 {
		t.Errorf("Serve() = %v with %d hits, want 2 hits", got.err, len(got.records))
	}
	if waited < 10*time.Second || waited > 20*time.Second {
		t.Errorf("waited %v over 20 failures, want growing waits of at most 1s", waited)
	}
	// Meanwhile the decoy looks fine from the outside, so it has to say that it isn't.
	if want := []error{syscall.EMFILE, nil}; !slices.Equal(got.troubles, want) {
		t.Errorf("troubles = %v, want %v", got.troubles, want)
	}
}

func TestStoppingDuringAWait(t *testing.T) {
	got := serve(t, func(_ *testing.T, l *fakeListener, _ func()) {
		for range 10 {
			l.queue <- syscall.EMFILE
		}
		synctest.Wait()
	})
	if got.err != nil || got.stopping != 0 {
		t.Errorf("Serve() = %v after %v, want no wait for the retry", got.err, got.stopping)
	}
}

func TestListenerClosedUnexpectedly(t *testing.T) {
	got := serve(t, func(_ *testing.T, l *fakeListener, _ func()) {
		_ = l.Close()
		synctest.Wait()
	})
	if !errors.Is(got.err, net.ErrClosed) {
		t.Errorf("Serve() = %v, want an error, because the decoy is dead", got.err)
	}
}

// A connection that arrives just as the decoy stops is still a hit.
func TestConnectionWhileStopping(t *testing.T) {
	got := serve(t, func(_ *testing.T, l *fakeListener, cancel func()) {
		client, server := net.Pipe()
		l.beforeAccept = cancel
		l.queue <- server
		if _, err := client.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("got %v, want the connection closed", err)
		}
	})
	if got.err != nil || len(got.records) != 1 {
		t.Errorf("Serve() = %v with %d hits, want 1 hit", got.err, len(got.records))
	}
}

// The hit must not depend on whether the client takes the reply.
func TestReply(t *testing.T) {
	for name, tt := range map[string]struct {
		read  bool
		after time.Duration
	}{
		"client reads it":      {true, 0},
		"client never does so": {false, maxDuration},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			result := serveTalk(t, func(conn *Conn) { _, _ = io.WriteString(conn, "hello") },
				func(_ *testing.T, l *fakeListener, _ func()) {
					conn := l.connect()
					if tt.read {
						got, _ = io.ReadAll(conn)
					}
					time.Sleep(2 * maxDuration)
				})
			if tt.read && string(got) != "hello" {
				t.Errorf("the client got %q, want hello", got)
			}
			if len(result.records) != 1 || result.records[0].after != tt.after || result.records[0].BytesIn != 0 {
				t.Errorf("got %+v, want one hit after %v", result.records, tt.after)
			}
		})
	}
}

var testLogin = protocol.Login{Method: protocol.PasswordLogin, User: []byte("root"), Password: []byte("toor")}

// A login attempt is its own hit. The connection gets one too only if it was already reported as partial.
func TestReportLogin(t *testing.T) {
	const s = time.Second
	for name, tt := range map[string]struct {
		attempts []time.Duration // When each attempt happens, in order.
		closes   time.Duration   // When the client hangs up.
		want     []string
	}{
		"quick":      {[]time.Duration{0, 1 * s}, 1500 * time.Millisecond, []string{"0s login", "1s login"}},
		"stays open": {[]time.Duration{1 * s, 30 * s}, 90 * s, []string{"1s login", "30s login"}},
		"slow":       {[]time.Duration{5 * s}, 6 * s, []string{"2s partial", "5s login", "6s complete"}},
		"never ends": {[]time.Duration{5 * s}, 90 * s, []string{"2s partial", "5s login", "1m0s complete"}},
		"none":       {nil, 1 * s, []string{"1s complete"}},
	} {
		t.Run(name, func(t *testing.T) {
			records := serveTalk(t, func(conn *Conn) {
				// An SSH library reads in the background too.
				done := make(chan struct{})
				go func() {
					defer close(done)
					readAll(conn)
				}()
				for _, at := range tt.attempts {
					time.Sleep(time.Until(conn.started.Add(at)))
					conn.ReportLogin(testLogin)
				}
				<-done
			}, func(_ *testing.T, l *fakeListener, _ func()) {
				conn := l.connect()
				time.Sleep(tt.closes)
				_ = conn.Close()
				time.Sleep(maxDuration)
			}).records

			var got []string
			ids := map[string]string{}
			for _, r := range records {
				kind := "complete"
				switch {
				case r.login != nil:
					kind = "login"
					if !reflect.DeepEqual(*r.login, testLogin) {
						t.Errorf("wrong login: %+v", *r.login)
					}
				case r.Partial:
					kind = "partial"
				}
				got = append(got, fmt.Sprintf("%v %s", r.after, kind))
				ids[kind] = r.id
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if ids["partial"] != "" && ids["partial"] != ids["complete"] {
				t.Error("the partial and the complete hit have different IDs")
			}
			if ids["login"] != "" && ids["login"] == ids["complete"] {
				t.Error("the login and the connection have the same ID")
			}
		})
	}
}

// A login attempt says where it came from, just like any other hit.
func TestReportLoginSource(t *testing.T) {
	var got protocol.Hit
	client, server := net.Pipe()
	_ = client.Close()
	conn := newConn("test", server, func(h protocol.Hit) { got = h })
	conn.hit.Source.Port, conn.hit.Dest.Port = 1, 2
	conn.ReportLogin(testLogin)
	if got.Via != protocol.Listener || got.Decoy != conn.hit.Decoy || got.Source != conn.hit.Source ||
		got.Dest != conn.hit.Dest || got.Event != "hit" || got.Time.IsZero() {
		t.Errorf("wrong hit: %+v", got)
	}
	_ = conn.Close()
}

func TestAttachLogin(t *testing.T) {
	records := serveTalk(t, func(conn *Conn) {
		conn.AttachLogin(testLogin)
		readAll(conn)
	}, func(_ *testing.T, l *fakeListener, _ func()) {
		conn := l.connect()
		time.Sleep(3 * time.Second)
		_ = conn.Close()
	}).records
	if len(records) != 2 {
		t.Fatalf("%d hits, want a partial and a complete one", len(records))
	}
	for _, r := range records {
		if r.login != nil || r.Login == nil || !reflect.DeepEqual(*r.Login, testLogin) {
			t.Errorf("wrong hit: %+v", r)
		}
	}
}

// A library may still be using the connection in the background when it ends.
func TestNothingIsReportedAfterTheEnd(t *testing.T) {
	hits := 0
	client, server := net.Pipe()
	_ = client.Close()
	conn := newConn("test", server, func(protocol.Hit) { hits++ })
	conn.finish()
	conn.ReportLogin(testLogin)
	if conn.stillOpen() {
		t.Error("the connection is still open after it ended")
	}
	if hits != 1 {
		t.Errorf("%d hits, want only the one for the connection", hits)
	}
}

func TestTCPDropsNothing(t *testing.T) {
	if n, err := (&TCP{}).Dropped(); n != 0 || err != nil {
		t.Errorf("Dropped() = %d, %v; want 0", n, err)
	}
}
