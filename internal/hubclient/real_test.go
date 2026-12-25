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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	t.Cleanup(c.http.CloseIdleConnections)
	return c, &logged
}

func trustServer(c *Client, server *httptest.Server) {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	c.http.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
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
	addresses := map[string]bool{}
	c, _ := connect(t, func(w http.ResponseWriter, r *http.Request) {
		addresses[r.RemoteAddr] = true
		_, _ = io.WriteString(w, strings.Repeat("x", 1000))
	}, tls.VersionTLS13, true)
	for range 3 {
		c.sendHeartbeat(t.Context(), protocol.NewHeartbeat(time.Now()))
	}
	if len(addresses) != 1 {
		t.Errorf("%d connections, want 1", len(addresses))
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
