package sshdecoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/protocol"
	"golang.org/x/crypto/ssh"
)

// These tests use a real SSH client over loopback. The limits are tested in the decoy package.

func start(t *testing.T) (addr string, hits chan protocol.Hit) {
	t.Helper()
	d, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hits = make(chan protocol.Hit, 100)
	done := make(chan error, 1)
	go func() { done <- d.Serve(ctx, func(h protocol.Hit) { hits <- h }) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve() = %v", err)
		}
		if len(hits) != 0 {
			t.Errorf("%d more hits than expected", len(hits))
		}
	})
	return fmt.Sprintf("127.0.0.1:%d", d.Port()), hits
}

func next(t *testing.T, hits chan protocol.Hit) protocol.Hit {
	t.Helper()
	select {
	case h := <-hits:
		if h.Decoy.Type != "ssh" || h.Dest.Proto != "tcp" || h.Source.Claimed || h.Via != protocol.Listener {
			t.Errorf("wrong hit: %+v, decoy %+v", h, *h.Decoy)
		}
		return h
	case <-time.After(10 * time.Second):
		t.Fatal("no hit")
		panic("unreachable")
	}
}

func nextLogin(t *testing.T, hits chan protocol.Hit) protocol.Login {
	t.Helper()
	attempt, ok := next(t, hits).Detail.(protocol.Attempt)
	if !ok {
		t.Fatal("the hit isn't a login attempt")
	}
	return attempt.Login
}

// login tries to log in, and fails the test if that works.
func login(t *testing.T, addr string, config *ssh.ClientConfig) {
	t.Helper()
	if config.HostKeyCallback == nil {
		config.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	}
	config.Timeout = 10 * time.Second
	client, err := ssh.Dial("tcp", addr, config)
	if err == nil {
		_ = client.Close()
		t.Fatal("the decoy let someone in")
	}
	if !strings.Contains(err.Error(), "unable to authenticate") && !strings.Contains(err.Error(), "too many") {
		t.Errorf("the login failed in the wrong way: %v", err)
	}
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestRecordsPasswords(t *testing.T) {
	addr, hits := start(t)
	for _, tt := range [][2]string{
		{"root", "hunter2"},
		{"root", ""},
		{"", "x"},
		{"\x00\xff\r\n", "\xfe\x00 \n"},
		{strings.Repeat("u", 1000), strings.Repeat("p", 20000)},
	} {
		login(t, addr, &ssh.ClientConfig{User: tt[0], Auth: []ssh.AuthMethod{ssh.Password(tt[1])}})
		want := protocol.Login{Method: protocol.PasswordLogin, User: []byte(tt[0]), Password: []byte(tt[1])}
		if got := nextLogin(t, hits); !reflect.DeepEqual(got, want) {
			t.Errorf("got %.100q, want %.100q", got, want)
		}
	}
}

func TestRecordsKeys(t *testing.T) {
	addr, hits := start(t)
	keys := []ssh.Signer{newSigner(t), newSigner(t)}
	login(t, addr, &ssh.ClientConfig{User: "git", Auth: []ssh.AuthMethod{ssh.PublicKeys(keys...)}})
	for _, key := range keys {
		want := protocol.Login{Method: protocol.PublicKeyLogin, User: []byte("git"), PublicKey: key.PublicKey().Marshal()}
		if got := nextLogin(t, hits); !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

// Someone guessing passwords is cut off after a few, as on a real server. Every guess is its own hit.
func TestManyPasswordsOnOneConnection(t *testing.T) {
	addr, hits := start(t)
	tries := 0
	guess := ssh.PasswordCallback(func() (string, error) {
		tries++
		return fmt.Sprint("guess ", tries), nil
	})
	login(t, addr, &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(guess, 100)}})
	// Each attempt is reported before it's refused, so they're all here by now.
	if tries != 6 || len(hits) != tries {
		t.Errorf("the client made %d attempts with %d hits, want 6 of each", tries, len(hits))
	}
	ids := map[string]bool{}
	for i := range len(hits) {
		hit := next(t, hits)
		ids[hit.ID] = true
		if got, want := string(hit.Detail.(protocol.Attempt).Login.Password), fmt.Sprint("guess ", i+1); got != want {
			t.Errorf("attempt %d has password %q, want %q", i+1, got, want)
		}
	}
	if len(ids) != tries {
		t.Errorf("%d different IDs, want %d", len(ids), tries)
	}
}

// Asking to log in with nothing isn't an attempt, but the connection is still a hit.
func TestNoCredentials(t *testing.T) {
	addr, hits := start(t)
	login(t, addr, &ssh.ClientConfig{User: "root"})
	capture, ok := next(t, hits).Detail.(protocol.Capture)
	if !ok || !bytes.HasPrefix(capture.Bytes, []byte("SSH-2.0-Go\r\n")) || capture.Partial || capture.Login != nil {
		t.Errorf("wrong capture: %+v", capture)
	}
}

// A scanner reads the version and leaves. It must see what a real server sends.
func TestVersion(t *testing.T) {
	addr, hits := start(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || line != version+"\r\n" {
		t.Errorf("version = %q, %v", line, err)
	}
	_ = conn.Close()
	if capture := next(t, hits).Detail.(protocol.Capture); capture.BytesIn != 0 {
		t.Errorf("captured %q, want nothing", capture.Bytes)
	}
}

func TestNotSSH(t *testing.T) {
	for name, sent := range map[string]string{
		"HTTP":          "GET / HTTP/1.1\r\n\r\n",
		"old SSH":       "SSH-1.5-x\r\n",
		"broken packet": "SSH-2.0-x\r\n\xff\xff\xff\xff\xff\xff\xff\xff",
		"cut short":     "SSH-2.0",
	} {
		t.Run(name, func(t *testing.T) {
			addr, hits := start(t)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := io.WriteString(conn, sent); err != nil {
				t.Fatal(err)
			}
			_ = conn.(*net.TCPConn).CloseWrite()
			if got := next(t, hits).Detail.(protocol.Capture).Bytes; string(got) != sent {
				t.Errorf("captured %q, want %q", got, sent)
			}
		})
	}
}

// The keys must stay the same, or a client that comes back is warned that something is wrong.
func TestHostKeys(t *testing.T) {
	seen := map[string][]byte{}
	for range 2 { // Two decoys of the same agent.
		addr, hits := start(t)
		for _, algorithm := range []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519} {
			login(t, addr, &ssh.ClientConfig{
				HostKeyAlgorithms: []string{algorithm},
				HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
					if old := seen[algorithm]; old != nil && !bytes.Equal(old, key.Marshal()) {
						t.Errorf("the %s key changed", algorithm)
					}
					seen[algorithm] = key.Marshal()
					return nil
				},
			})
			next(t, hits)
		}
	}
	if len(seen) != 3 {
		t.Errorf("%d kinds of key, want 3", len(seen))
	}
}

func TestListenFailures(t *testing.T) {
	taken, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	if _, err := Listen(uint16(taken.Addr().(*net.TCPAddr).Port)); err == nil || decoy.Reason(err) != "address in use" {
		t.Errorf("Listen() = %v, want address in use", err)
	}

	broken := errors.New("no randomness")
	for name, generate := range map[string]func() (crypto.Signer, error){
		"can't make an SSH host key: no randomness": func() (crypto.Signer, error) { return nil, broken },
		// SSH has no P-224 keys.
		"can't use an SSH host key": func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P224(), rand.Reader) },
	} {
		_, err := listen(0, func() ([]ssh.Signer, error) { return makeHostKeys([]func() (crypto.Signer, error){generate}) })
		if err == nil || !strings.HasPrefix(err.Error(), name) {
			t.Errorf("listen() = %v, want %s", err, name)
		}
	}
}

// fakeConn is a client that sends some bytes and then hangs up.
type fakeConn struct {
	net.Conn
	io.Reader
}

func (c fakeConn) Read(p []byte) (int, error)  { return c.Reader.Read(p) }
func (c fakeConn) Write(p []byte) (int, error) { return len(p), nil }
func (c fakeConn) Close() error                { return nil }

// Whatever a client sends, the decoy must not crash or hang. A login needs an encrypted connection first, which
// random bytes can't set up, so it must not see one either.
func FuzzConnection(f *testing.F) {
	for _, seed := range []string{"", "SSH-2.0-x\r\n", "SSH-2.0-x\r\n\x00\x00\x00\x0c\x0a\x14", "GET / HTTP/1.1\r\n\r\n"} {
		f.Add([]byte(seed))
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		talk(fakeConn{Reader: bytes.NewReader(data)}, []ssh.Signer{signer}, func(l protocol.Login) {
			t.Errorf("found a login: %+v", l)
		})
	})
}
