package httpdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests use real connections over loopback. The limits are tested in the decoy package.

func start(t *testing.T) (addr string, hits chan protocol.Hit) {
	t.Helper()
	d, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hits = make(chan protocol.Hit, 100)
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, func(h protocol.Hit) { hits <- h }, func(error) {}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve() = %v", err)
		}
		if len(hits) != 0 {
			t.Errorf("%d more hits, want one per request", len(hits))
		}
	})
	return fmt.Sprintf("127.0.0.1:%d", d.Port()), hits
}

func next(t *testing.T, hits chan protocol.Hit) protocol.Capture {
	t.Helper()
	select {
	case h := <-hits:
		if h.Decoy.Type != "http" || h.Dest.Proto != "tcp" || h.Source.Claimed {
			t.Errorf("wrong hit: %+v, decoy %+v", h, *h.Decoy)
		}
		return h.Detail.(protocol.Capture)
	case <-time.After(10 * time.Second):
		t.Fatal("no hit")
		panic("unreachable")
	}
}

// exchange sends raw bytes and returns everything the decoy replies.
func exchange(t *testing.T, addr, sent string, hangUp bool) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, sent); err != nil {
		t.Fatal(err)
	}
	if hangUp {
		_ = conn.(*net.TCPConn).CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Errorf("the decoy didn't close the connection properly: %v", err)
	}
	return string(got)
}

// Every request gets the same reply and is recorded exactly as it was sent.
func TestRecordsRequests(t *testing.T) {
	for name, tt := range map[string]struct {
		sent   string
		hangUp bool
	}{
		"page":             {"GET / HTTP/1.1\r\nHost: 192.0.2.40\r\n\r\n", false},
		"login":            {"GET /admin HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n", false},
		"form":             {"POST /login HTTP/1.1\r\nContent-Length: 11\r\n\r\nuser=a&pw=b", false},
		"chunked":          {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", false},
		"proxy attempt":    {"CONNECT 198.51.100.7:443 HTTP/1.1\r\n\r\n", false},
		"path traversal":   {"GET /../../etc/passwd HTTP/1.1\r\n\r\n", false},
		"broken and nasty": {"\x00\xff /a b\x01${jndi:ldap://x} HTTP/9.9\nFoo\nX: \xff\n\n", false},
		"cut short":        {"GET / HTTP/1.1\r\nHost: 192.0", true},
		"body cut short":   {"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc", true},
		"not HTTP":         {"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", true},
		"nothing":          {"", true},
	} {
		t.Run(name, func(t *testing.T) {
			addr, hits := start(t)
			if got := exchange(t, addr, tt.sent, tt.hangUp); got != reply {
				t.Errorf("reply = %q", got)
			}
			capture := next(t, hits)
			if string(capture.Bytes) != tt.sent || capture.BytesIn != len(tt.sent) || capture.Truncated || capture.Partial {
				t.Errorf("wrong capture: %+v", capture)
			}
		})
	}
}

// A real client must see a login prompt, and a refusal whatever it logs in with.
func TestRealClient(t *testing.T) {
	addr, hits := start(t)
	login := func(user, password string) *http.Request {
		body := struct{ io.Reader }{strings.NewReader("hello")} // An unknown length, so it's sent in chunks.
		r, err := http.NewRequest("POST", "http://"+addr+"/x?y=z", body)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			r.SetBasicAuth(user, password)
		}
		return r
	}
	for _, r := range []*http.Request{login("", ""), login("admin", "hunter2"), login("root", "toor")} {
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || len(body) != 0 || err != nil || !resp.Close ||
			resp.Header.Get("WWW-Authenticate") != `Basic realm="Restricted"` {
			t.Errorf("got %s, %v, body %q, %v", resp.Status, resp.Header, body, err)
		}

		capture := next(t, hits)
		if wantUser, wantPassword, ok := r.BasicAuth(); ok != (capture.Login != nil) ||
			ok && (string(capture.Login.User) != wantUser || string(capture.Login.Password) != wantPassword) {
			t.Errorf("login = %+v, want %q %q", capture.Login, wantUser, wantPassword)
		}
		recorded, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(capture.Bytes)))
		if err != nil {
			t.Fatal(err)
		}
		user, password, _ := recorded.BasicAuth()
		wantUser, wantPassword, _ := r.BasicAuth()
		body, _ = io.ReadAll(recorded.Body)
		if user != wantUser || password != wantPassword || recorded.RequestURI != "/x?y=z" || string(body) != "hello" {
			t.Errorf("recorded %q:%q %s %q", user, password, recorded.RequestURI, body)
		}
	}
}

func TestHugeRequest(t *testing.T) {
	addr, hits := start(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// The decoy may hang up while this is still being sent.
	_, _ = io.WriteString(conn, "GET /"+strings.Repeat("a", 1<<20))
	if capture := next(t, hits); len(capture.Bytes) != protocol.MaxCapture || !capture.Truncated {
		t.Errorf("captured %d bytes, truncated %v", len(capture.Bytes), capture.Truncated)
	}
}

func TestListenOnATakenPort(t *testing.T) {
	taken, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	if _, err := Listen(uint16(taken.Addr().(*net.TCPAddr).Port)); err == nil || decoy.Reason(err) != "address in use" {
		t.Errorf("Listen() = %v, want address in use", err)
	}
}

// readRequest must stop exactly where the request ends. Too early loses part of the request. Too late
// leaves the client waiting for a reply.
func TestReadRequest(t *testing.T) {
	const more = "GET /next"
	for name, tt := range map[string]struct {
		request string
		err     error // When set, the request never ends, so everything is read.
	}{
		// The empty lines inside these chunks would end the request early if the size were misread.
		"chunk size in hex":          {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n\r\n\r\n456789\r\n0\r\n\r\n", nil},
		"chunk with extension":       {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\r\n\r\n\r\n4\r\n0\r\n\r\n", nil},
		"no headers":                 {"GET / HTTP/1.1\r\n\r\n", nil},
		"plain newlines":             {"GET / HTTP/1.1\nA: b\n\n", nil},
		"empty line first":           {"\r\nGET / HTTP/1.1\r\n\r\n", nil},
		"only empty lines":           {"\r\n\r\n", nil},
		"length":                     {"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc", nil},
		"length in odd case":         {"POST / HTTP/1.1\r\ncONTENT-lENGTH :3 \r\nA: b\r\n\r\nabc", nil},
		"length on a continued line": {"POST / HTTP/1.1\r\nA: b\r\n Content-Length: 3\r\n\r\n", nil},
		"chunks in HTTP/1.0":         {"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n", nil},
		"length zero":                {"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", nil},
		"length negative":            {"POST / HTTP/1.1\r\nContent-Length: -3\r\n\r\n", nil},
		"length not a number":        {"POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n", nil},
		"length missing":             {"POST / HTTP/1.1\r\nContent-Length\r\n\r\n", nil},
		"length huge":                {"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n", io.EOF},
		"chunks":                     {"POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\nA\r\n0123456789\r\n1;x=y\r\nz\r\n0\r\n\r\n", nil},
		"chunks with headers":        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\nA: b\r\nC: d\r\n\r\n", nil},
		"chunks and length":          {"POST / HTTP/1.1\r\nContent-Length: 50\r\nTransfer-Encoding: gzip, chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n", nil},
		"chunk size broken":          {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n\r\n", nil},
		"chunk size huge":            {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffff\r\n", io.EOF},
		"chunk too long":             {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nabc\r\n", io.EOF},
		"no line after chunk":        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc", io.EOF},
		"no chunk":                   {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", io.EOF},
		"no end after chunks":        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nA: b\r\n", io.EOF},
		"nothing after empties":      {"\r\n", io.EOF},
		"no end to the headers":      {"GET / HTTP/1.1\r\nA: b\r\n", io.EOF},
		"no end to the first line":   {"GET / HTTP/1.1", io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			for _, slow := range []bool{false, true} {
				var source io.Reader = strings.NewReader(tt.request + more)
				if slow {
					source = iotest.OneByteReader(source)
				}
				r := bufio.NewReader(source)
				err := readRequest(r, func(protocol.Login) { t.Error("found a login") })
				if !errors.Is(err, tt.err) {
					t.Errorf("readRequest() = %v, want %v", err, tt.err)
				}
				rest, _ := io.ReadAll(r)
				if tt.err == nil && string(rest) != more {
					t.Errorf("left %q, want %q", rest, more)
				}
				if tt.err != nil && len(rest) != 0 {
					t.Errorf("left %q, want everything read", rest)
				}
			}
		})
	}
}

func TestLogin(t *testing.T) {
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, tt := range map[string]struct {
		headers string
		want    []string // The username and password, or nothing if there's no login.
	}{
		"login":              {"Authorization: " + basic("admin:hunter2"), []string{"admin", "hunter2"}},
		"odd case and space": {"aUTHORIZATION : \t bASIC YTpi \t", []string{"a", "b"}},
		"empty":              {"Authorization: " + basic(":"), []string{"", ""}},
		"colon in password":  {"Authorization: " + basic("a:b:c"), []string{"a", "b:c"}},
		"not text":           {"Authorization: " + basic("\x00\xff:\n\xfe"), []string{"\x00\xff", "\n\xfe"}},
		"first of two":       {"Authorization: " + basic("a:b") + "\r\nAuthorization: " + basic("c:d"), []string{"a", "b"}},
		"several spaces":     {"Authorization: Basic   YTpi", []string{"a", "b"}},
		"after another kind": {"Authorization: Bearer x\r\nAuthorization: " + basic("a:b"), []string{"a", "b"}},
		"after a broken one": {"Authorization: Basic !!!\r\nAuthorization: " + basic("a:b"), []string{"a", "b"}},
		"no colon":           {"Authorization: " + basic("admin"), nil},
		"broken base64":      {"Authorization: Basic !!!", nil},
		"another kind":       {"Authorization: Bearer YTpi", nil},
		"only the kind":      {"Authorization: Basic", nil},
		"no value":           {"Authorization", nil},
		"none":               {"Host: x", nil},
	} {
		t.Run(name, func(t *testing.T) {
			// The body never arrives, and the login must be found anyway.
			request := "POST / HTTP/1.1\r\nContent-Length: 5\r\n" + tt.headers + "\r\n\r\n"
			var got []protocol.Login
			err := readRequest(bufio.NewReader(strings.NewReader(request)), func(l protocol.Login) { got = append(got, l) })
			if !errors.Is(err, io.EOF) {
				t.Errorf("readRequest() = %v, want EOF", err)
			}
			var want []protocol.Login
			if tt.want != nil {
				want = []protocol.Login{{Method: protocol.PasswordLogin, User: []byte(tt.want[0]), Password: []byte(tt.want[1])}}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// fakeConn is a client that sends some bytes and keeps what it gets.
type fakeConn struct {
	io.Reader
	bytes.Buffer
}

func (c *fakeConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }

// severalSpaces matches the first word of a header's value and all the spaces after it.
var severalSpaces = regexp.MustCompile(`^([^ ]*) +`)

// Whatever a client sends, it gets the same reply. When Go's own HTTP server would accept a request, both must
// agree on where it ends.
func FuzzRequest(f *testing.F) {
	for _, seed := range []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabcdef",
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b\r\nabc\r\n0\r\nA: b\r\n\r\nmore",
		"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer x\r\nAuthorization: Basic   YWRtaW46aHVudGVyMg==\r\n\r\n",
		"\r\n\r\n", "\x16\x03\x01",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		conn := &fakeConn{Reader: bytes.NewReader(data)}
		var found *protocol.Login
		talk(conn, func(l protocol.Login) { found = &l })
		if got := conn.String(); got != reply {
			t.Errorf("reply = %q", got)
		}

		r := bufio.NewReader(bytes.NewReader(data))
		request, err := http.ReadRequest(r)
		if err != nil || !request.ProtoAtLeast(1, 1) {
			// Go ignores chunks in HTTP/1.0. The decoy reads them, to record as much as it can.
			return
		}
		if bytes.Contains(data, []byte(" :")) || bytes.Contains(data, []byte("\t:")) {
			// Go ignores a header with a space before the colon. The decoy reads it, for the same reason.
			return
		}
		// Go looks only at the first Authorization header, and accepts only one space after Basic. The decoy finds more.
		var user, password string
		ok := false
		for _, value := range request.Header.Values("Authorization") {
			request.Header.Set("Authorization", severalSpaces.ReplaceAllString(value, "$1 "))
			if user, password, ok = request.BasicAuth(); ok {
				break
			}
		}
		continued := bytes.Contains(data, []byte("\n ")) || bytes.Contains(data, []byte("\n\t")) // Go joins these.
		if !continued && (ok != (found != nil) || ok && (string(found.User) != user || string(found.Password) != password)) {
			t.Errorf("found %+v, but Go finds %q %q %v", found, user, password, ok)
		}
		if _, err := io.Copy(io.Discard, request.Body); err != nil {
			return
		}
		want, _ := io.ReadAll(r)

		r = bufio.NewReader(bytes.NewReader(data))
		if err := readRequest(r, func(protocol.Login) {}); err != nil {
			t.Fatalf("readRequest() = %v, but Go accepts the request", err)
		}
		if got, _ := io.ReadAll(r); !bytes.Equal(got, want) {
			t.Errorf("left %q, but Go leaves %q", got, want)
		}
	})
}
