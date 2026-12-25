//go:build e2e

package e2e

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	proxyUser     = "agent"
	proxyPassword = "proxy-secret"
	// proxiedHub is a name that only the proxy knows, so nothing arrives without it.
	proxiedHub = "hub.example.com"
)

// newProxy starts a proxy of this type on an address of this machine, and returns its URL. It sends everything to one
// address, and only for the right user.
func newProxy(t *testing.T, ip, scheme, to string, certificate *tls.Certificate) string {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := listener.Addr().String()
	if scheme == "https" {
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{*certificate}})
	}
	accept := acceptConnect
	if scheme == "socks5" {
		accept = acceptSOCKS
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				from := bufio.NewReader(conn)
				if err := accept(from, conn); err != nil {
					t.Errorf("the %s proxy got a wrong request: %v", scheme, err)
					return
				}
				hub, err := net.Dial("tcp", to)
				if err != nil {
					return // The test is over.
				}
				defer func() { _ = hub.Close() }()
				go func() { _, _ = io.Copy(hub, from) }()
				_, _ = io.Copy(conn, hub)
			}()
		}
	}()
	return scheme + "://" + proxyUser + ":" + proxyPassword + "@" + address
}

// acceptConnect does what an HTTP proxy does before it passes on the connection.
func acceptConnect(from *bufio.Reader, to io.Writer) error {
	r, err := http.ReadRequest(from)
	if err != nil {
		return err
	}
	user, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
	if r.Method != http.MethodConnect || r.Host != proxiedHub+":443" || user != proxyUser || password != proxyPassword || r.Header.Get("Authorization") != "" {
		return fmt.Errorf("%s %s %v", r.Method, r.Host, r.Header)
	}
	_, err = io.WriteString(to, "HTTP/1.1 200 OK\r\n\r\n")
	return err
}

// acceptSOCKS does the same for SOCKS5, of RFC 1928 and RFC 1929.
func acceptSOCKS(from *bufio.Reader, to io.Writer) error {
	methods := make([]byte, 2)
	_, err := io.ReadFull(from, methods)
	_, skipErr := from.Discard(int(methods[1]))
	_, writeErr := to.Write([]byte{5, 2}) // It wants a username and password.
	if err = errors.Join(err, skipErr, writeErr); err != nil {
		return err
	}
	for _, step := range []struct{ want, answer string }{
		{fmt.Sprintf("\x01%c%s%c%s", len(proxyUser), proxyUser, len(proxyPassword), proxyPassword), "\x01\x00"},
		{fmt.Sprintf("\x05\x01\x00\x03%c%s\x01\xbb", len(proxiedHub), proxiedHub), "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"},
	} {
		got := make([]byte, len(step.want))
		if _, err := io.ReadFull(from, got); err != nil || string(got) != step.want {
			return fmt.Errorf("%q, %v", got, err)
		}
		if _, err := io.WriteString(to, step.answer); err != nil {
			return err
		}
	}
	return nil
}

func TestDocsProxy(t *testing.T) {
	gateway := gatewayOf(t, "bridge")
	run := func(t *testing.T, h *hub, options ...string) string {
		t.Helper()
		return start(t, append(append([]string{"--read-only", "--cap-drop", "ALL", "--volume", h.cert + ":/hub.crt:ro", "--env", "SSL_CERT_FILE=/hub.crt",
			"--env", "BUSYBODY_TOKEN=" + token, "--env", "BUSYBODY_NAME=behind-a-proxy", "--env", "BUSYBODY_DECOYS=tcp:5432"}, options...), os.Getenv("IMAGE"))...)
	}
	// arrives checks that a heartbeat and a hit arrive, and that the log doesn't have the proxy's password.
	arrives := func(t *testing.T, h *hub, id string) {
		t.Helper()
		waitFor(t, "a heartbeat through the proxy", func() bool { return len(h.from("behind-a-proxy", "heartbeat")) > 0 })
		conn, err := net.Dial("tcp", docker(t, "inspect", id, "--format", "{{.NetworkSettings.Networks.bridge.IPAddress}}")+":5432")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		waitForHit(t, h, "behind-a-proxy", 5432)
		if log := docker(t, "logs", id); strings.Contains(log, proxyPassword) || strings.Contains(log, "ERROR") {
			t.Errorf("log:\n%s", log)
		}
	}
	const toName = "BUSYBODY_HUB=https://" + proxiedHub

	docsSay(t, "It can start with\n  `http://`, `https://` or `socks5://`, and can contain a username and password.")
	for _, scheme := range []string{"http", "https", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			h := newHub(t, gateway)
			arrives(t, h, run(t, h, "--env", toName, "--env", "HTTPS_PROXY="+newProxy(t, gateway, scheme, h.address(), &h.certificate)))
		})
	}
	t.Run("directly", func(t *testing.T) {
		docsSay(t, "**`NO_PROXY`** lists the addresses to connect to directly, separated by commas.")
		h := newHub(t, gateway)
		arrives(t, h, run(t, h, "--env", "BUSYBODY_HUB="+h.url, "--env", "HTTPS_PROXY=http://"+gateway+":1", "--env", "NO_PROXY=192.0.2.1,"+gateway))
	})
	t.Run("one that decrypts", func(t *testing.T) {
		docsSay(t, "The agent refuses to connect through one, unless you\ntrust it by setting `SSL_CERT_FILE`")
		h, inspector := newHub(t, gateway), newHub(t, gateway) // Each has its own certificate.
		proxy := "HTTPS_PROXY=" + newProxy(t, gateway, "http", inspector.address(), nil)
		id := run(t, h, "--env", toName, "--env", proxy)
		waitFor(t, "the reason in the log", func() bool { return strings.Contains(docker(t, "logs", id), "certificate") })
		time.Sleep(2 * time.Second) // It tries again after about a second.
		if got := inspector.from("behind-a-proxy", "heartbeat"); len(got) != 0 {
			t.Errorf("the proxy could read %+v", got)
		}
		arrives(t, inspector, run(t, inspector, "--env", toName, "--env", proxy))
	})
}
