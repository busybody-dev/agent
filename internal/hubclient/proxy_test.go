package hubclient

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/protocol"
)

const (
	proxyPassword = "proxys-own-password"
	envProxy      = "http://agent:" + proxyPassword + "@proxy.example:3128"
)

// Go reads these variables only once in the life of a program, so they're set for all the tests in this
// package. Tests that need another proxy, or none, don't use New.
func TestMain(m *testing.M) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		_ = os.Unsetenv(name)
	}
	_ = os.Setenv("HTTPS_PROXY", envProxy)
	_ = os.Setenv("NO_PROXY", "direct.example")
	m.Run()
}

func TestProxyFromStandardVariables(t *testing.T) {
	for hub, want := range map[string]string{
		"https://hub.example":            envProxy,
		"https://hub.example:8443/in":    envProxy,
		"https://direct.example":         "",
		"https://hub.direct.example/in":  "",
		"https://127.0.0.1:8443":         "", // Go never uses a proxy for the machine itself.
		"https://notdirect.example:8443": envProxy,
	} {
		var logged bytes.Buffer
		c, err := New(config.Config{Hub: hub}, "", slog.New(slog.NewTextHandler(&logged, nil)))
		if err != nil {
			t.Fatal(err)
		}
		used, err := c.hitsHTTP.Transport.(*http.Transport).Proxy(c.request)
		if err != nil {
			t.Fatal(err)
		}
		for _, proxy := range []*url.URL{c.proxy, used} {
			if got := proxy; (got == nil) != (want == "") || got != nil && got.String() != want {
				t.Errorf("proxy for %s = %v, want %q", hub, got, want)
			}
		}
		if said := strings.Contains(logged.String(), "proxy=proxy.example:3128"); said != (want != "") {
			t.Errorf("the log for %s says %q", hub, logged.String())
		}
		if strings.Contains(logged.String(), proxyPassword) {
			t.Errorf("the log has the proxy's password: %s", logged.String())
		}
	}
}

func TestUnusableProxy(t *testing.T) {
	broken := func(*http.Request) (*url.URL, error) { return nil, errors.New("invalid proxy address " + envProxy) }
	_, err := newClient(config.Config{Hub: "https://hub.example"}, "", slog.Default(), broken)
	if err == nil || strings.Contains(err.Error(), proxyPassword) || !strings.Contains(err.Error(), "HTTPS_PROXY") {
		t.Errorf("err = %v, want one that names the variable and not the password", err)
	}
}

// throughProxy returns a client that can only reach its hub, called example.com, through the proxy.
func throughProxy(t *testing.T, proxy *httptest.Server, hub *httptest.Server) (*Client, *bytes.Buffer) {
	t.Helper()
	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	address.User = url.UserPassword("agent", proxyPassword)
	var logged bytes.Buffer
	cfg := config.Config{Token: config.NewSecret(token), Hub: "https://example.com", Name: "fake-db-01"}
	c, err := newClient(cfg, "2026.1225.1", slog.New(slog.NewTextHandler(&logged, nil)), http.ProxyURL(address))
	if err != nil {
		t.Fatal(err)
	}
	trustServer(c, hub)
	c.promise = func(string, time.Duration) {}
	t.Cleanup(func() { closeConnections(c) })
	return c, &logged
}

func TestSendsThroughAProxy(t *testing.T) {
	t.Run("http", func(t *testing.T) { sendThroughAProxy(t, httptest.NewServer) })
	t.Run("https", func(t *testing.T) { sendThroughAProxy(t, httptest.NewTLSServer) })
}

func sendThroughAProxy(t *testing.T, start func(http.Handler) *httptest.Server) {
	var arrived []string
	hub := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("wrong headers at the hub: %v", r.Header)
		}
		arrived = append(arrived, string(body))
	}))
	defer hub.Close()

	connects := 0
	proxy := start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects++
		user, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
		if r.Method != http.MethodConnect || r.Host != "example.com:443" || user != "agent" || password != proxyPassword {
			t.Errorf("wrong request at the proxy: %s %s as %s", r.Method, r.Host, user)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("the proxy can see the token")
		}
		to, err := net.Dial("tcp", hub.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		from, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(from, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(to, from)
			_ = to.Close()
		}()
		go func() {
			_, _ = io.Copy(from, to)
			_ = from.Close()
		}()
	}))
	defer proxy.Close()

	c, logged := throughProxy(t, proxy, hub)
	c.sendHeartbeat(t.Context(), protocol.NewHeartbeat(time.Now()))
	c.Report(hit("a", 0))
	if rest, _ := c.deliver(t.Context(), c.queue.take(math.MaxInt)); len(rest) != 0 {
		t.Error("the hit wasn't sent")
	}
	if len(arrived) != 2 || !strings.Contains(arrived[0], `"address":"127.0.0.1"`) || !strings.Contains(arrived[1], `"id":"a"`) {
		t.Errorf("arrived at the hub: %v", arrived)
	}
	if connects != 2 {
		t.Errorf("%d connections through the proxy, want one for heartbeats and one for hits", connects)
	}
	if strings.Contains(logged.String(), "ERROR") || strings.Contains(logged.String(), proxyPassword) {
		t.Errorf("logged %s", logged)
	}
}

// A proxy that doesn't work is like a hub that can't be reached. The agent doesn't go around it, and doesn't
// mistake its answers for the hub's.
func TestBrokenProxy(t *testing.T) {
	hub := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the request reached the hub") }))
	defer hub.Close()
	for _, status := range []int{0, 401, 403, 407, 502} {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		if status == 0 {
			proxy.Close()
		}
		c, logged := throughProxy(t, proxy, hub)
		c.Report(hit("a", 0))
		rest, wait := c.deliver(t.Context(), c.queue.take(math.MaxInt))
		if len(rest) != 1 || wait > 2*time.Second {
			t.Errorf("%d: %d hits left and a wait of %v, want 1 hit and about a second", status, len(rest), wait)
		}
		if got := logged.String(); !strings.Contains(got, "can't be reached") || strings.Contains(got, proxyPassword) || strings.Contains(got, token) {
			t.Errorf("%d: the log says %s", status, got)
		}
		proxy.Close()
	}
}
