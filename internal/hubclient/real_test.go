package hubclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests use a real HTTPS server over loopback.

// connect returns a client for a server that runs handler. Unless trust is false, it trusts the server's
// certificate.
func connect(t *testing.T, handler http.HandlerFunc, maxTLS uint16, trust bool) (*Client, *bytes.Buffer) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: maxTLS}
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	var logged bytes.Buffer
	cfg := config.Config{Token: config.NewSecret(token), Hub: server.URL + "/base", Name: "fake-db-01"}
	c, err := New(cfg, "2026.1225.1", slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if trust {
		trustServer(c, server)
	}
	t.Cleanup(func() { closeConnections(c) })
	return c, &logged
}

func trustServer(c *Client, server *httptest.Server) {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	for _, client := range []*http.Client{c.hitsHTTP, c.heartbeatsHTTP} {
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	}
}

func closeConnections(c *Client) {
	c.hitsHTTP.CloseIdleConnections()
	c.heartbeatsHTTP.CloseIdleConnections()
}

func TestRequest(t *testing.T) {
	type received struct {
		request *http.Request
		body    []byte
	}
	got := make(chan received, 10)
	c, logged := connect(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{r, body}
		w.WriteHeader(http.StatusAccepted)
	}, tls.VersionTLS13, true)

	c.Report(hit("a", 0))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx, func() protocol.Heartbeat { return protocol.NewHeartbeat(time.Now()) }, func(string, time.Duration) {})
	}()
	seen := map[string]bool{}
	for range 2 {
		var r received
		select {
		case r = <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("no request")
		}
		if r.request.Method != "POST" || r.request.URL.Path != "/base/v1/events" || r.request.ProtoMajor != 1 ||
			r.request.ContentLength != int64(len(r.body)) {
			t.Errorf("wrong request: %+v", r.request)
		}
		for name, want := range map[string]string{
			"Authorization": "Bearer " + token,
			"Content-Type":  "application/json",
			"User-Agent":    "busybody-agent/2026.1225.1",
		} {
			if got := r.request.Header.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
		var event struct{ Event, Agent, Address string }
		if err := json.Unmarshal(r.body, &event); err != nil {
			t.Fatal(err)
		}
		seen[event.Event] = true
		if event.Agent != "fake-db-01" {
			t.Errorf("agent = %q", event.Agent)
		}
		if event.Event == "heartbeat" && event.Address != "127.0.0.1" {
			t.Errorf("address = %q, want the one used to reach the hub", event.Address)
		}
	}
	cancel()
	<-done
	if !seen["hit"] || !seen["heartbeat"] {
		t.Errorf("got %v, want a hit and a heartbeat", seen)
	}
	if logged.Len() != 0 {
		t.Errorf("logged %s", logged)
	}
}

func TestRefusesUnsafeConnections(t *testing.T) {
	ok := func(http.ResponseWriter, *http.Request) { t.Error("the request was sent") }
	for name, tt := range map[string]struct {
		maxTLS uint16
		trust  bool
		reason string
	}{
		"old TLS":           {tls.VersionTLS11, true, "protocol version"},
		"wrong certificate": {tls.VersionTLS13, false, "certificate"},
	} {
		c, logged := connect(t, ok, tt.maxTLS, tt.trust)
		c.sendHeartbeat(t.Context(), protocol.NewHeartbeat(time.Now()))
		if got := logged.String(); !strings.Contains(got, "can't be reached") || !strings.Contains(got, tt.reason) {
			t.Errorf("%s: the log says %s", name, got)
		}
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		requests := 0
		c, logged := connect(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			http.Redirect(w, r, "/elsewhere", status)
		}, tls.VersionTLS13, true)
		c.sendHeartbeat(t.Context(), protocol.NewHeartbeat(time.Now()))
		if requests != 1 || !strings.Contains(logged.String(), "redirect") {
			t.Errorf("%d: %d requests, want 1. The log says %s", status, requests, logged)
		}
	}
}

// Connections are used again, even when the hub answers with text.
func TestReusesConnections(t *testing.T) {
	var hits, heartbeats []string
	c, _ := connect(t, func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); bytes.Contains(body, []byte(`"event":"heartbeat"`)) {
			heartbeats = append(heartbeats, r.RemoteAddr)
		} else {
			hits = append(hits, r.RemoteAddr)
		}
		_, _ = io.WriteString(w, strings.Repeat("x", 1000))
	}, tls.VersionTLS13, true)
	c.promise = func(string, time.Duration) {}
	// Go makes a connection available again just after the request, so wait for that before using it again.
	available := make(chan error, 1)
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{PutIdleConn: func(err error) { available <- err }})
	wait := func() {
		select {
		case err := <-available:
			if err != nil {
				t.Errorf("a connection can't be used again: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("a connection didn't become available again")
		}
	}
	for range 3 {
		c.sendHeartbeat(ctx, protocol.NewHeartbeat(time.Now()))
		wait()
		c.Report(hit("a", 0))
		c.deliver(ctx, c.queue.take(math.MaxInt))
		wait()
	}
	for what, used := range map[string][]string{"hits": hits, "heartbeats": heartbeats} {
		if len(used) != 3 || len(slices.Compact(used)) != 1 {
			t.Errorf("the %s used the connections %q, want 3 times the same", what, used)
		}
	}
	// Giving up on a heartbeat can close its connection. That must not cut off a request for hits.
	if hits[0] == heartbeats[0] {
		t.Error("hits and heartbeats share a connection")
	}
}

// A hub, or what's in front of it, closes a connection that isn't used for a while. If that happens just as the agent
// uses it again, the event must still arrive. A heartbeat that fails isn't sent again, so the hub would miss it.
func TestConnectionClosedByTheHub(t *testing.T) {
	var mu sync.Mutex
	addresses := map[string]bool{}
	var bodies []string
	c, logged := connect(t, func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if addresses[r.RemoteAddr] {
			panic(http.ErrAbortHandler) // The connection closes without an answer.
		}
		addresses[r.RemoteAddr] = true
		if len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("the agent sends a header that the docs don't have")
		}
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
	}, tls.VersionTLS13, true)
	for _, data := range []string{"1", "2", "3"} {
		if answer := c.post(t.Context(), c.heartbeatsHTTP, []byte(data)); answer.kind != accepted {
			t.Errorf("request %s failed: %v", data, answer.err)
		}
	}
	if !slices.Equal(bodies, []string{"1", "2", "3"}) || logged.Len() != 0 {
		t.Errorf("the hub got %q, want each request once. The log says %s", bodies, logged)
	}
}

// A hub that closes every connection must not make the agent try without a pause.
func TestHubThatNeverAnswers(t *testing.T) {
	var requests atomic.Int32
	c, _ := connect(t, func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		panic(http.ErrAbortHandler)
	}, tls.VersionTLS13, true)
	if answer := c.post(t.Context(), c.heartbeatsHTTP, []byte("x")); answer.kind != temporary || requests.Load() != 1 {
		t.Errorf("%d requests, and the answer means %d, want 1 request and a temporary problem", requests.Load(), answer.kind)
	}
}

// Without file handles, the agent can't look up its address. It's still the same as before.
func TestAddressIsRemembered(t *testing.T) {
	var addresses []string
	c, _ := connect(t, func(_ http.ResponseWriter, r *http.Request) {
		var h protocol.Heartbeat
		_ = json.NewDecoder(r.Body).Decode(&h)
		addresses = append(addresses, h.Address)
	}, tls.VersionTLS13, true)
	hub := c.request.URL.Host
	for _, host := range []string{"hub.invalid", hub, "hub.invalid"} {
		c.proxy = &url.URL{Scheme: "http", Host: host} // Only used to look up the address.
		c.sendHeartbeat(t.Context(), protocol.NewHeartbeat(time.Now()))
	}
	if !slices.Equal(addresses, []string{"", "127.0.0.1", "127.0.0.1"}) {
		t.Errorf("addresses = %q, want none, and then the same one twice", addresses)
	}
}

func TestLocalAddress(t *testing.T) {
	c := fakeClient(t, io.Discard)
	c.request.URL.Host = "127.0.0.1:8443"
	if got := c.localAddress(t.Context()); got != "127.0.0.1" {
		t.Errorf("address = %q, want 127.0.0.1", got)
	}
	// Behind a proxy, this machine may not even be able to look up the hub's name.
	c.request.URL.Host = "hub.invalid"
	c.proxy = &url.URL{Scheme: "http", Host: "127.0.0.2:3128"}
	if got := c.localAddress(t.Context()); got != "127.0.0.1" {
		t.Errorf("address with a proxy = %q, want 127.0.0.1", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := c.localAddress(ctx); got != "" {
		t.Errorf("address without an answer = %q, want none", got)
	}
}
