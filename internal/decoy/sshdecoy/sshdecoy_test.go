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
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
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
	go func() { done <- d.Serve(ctx, func(h protocol.Hit) { hits <- h }, func(error) {}) }()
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

// offered returns what the decoy offers a client before it logs in, as OpenSSH's -vv option shows it.
func offered(t *testing.T, addr string) (lists [][]string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "SSH-2.0-x\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// The length of the packet and of its padding, the type of message, and a random cookie. Then come the lists, each
	// with its length: how to exchange keys, the host keys, and for each direction the ciphers, MACs and compression.
	header := make([]byte, 4+1+1+16)
	if _, err := io.ReadFull(r, header); err != nil {
		t.Fatal(err)
	}
	for range 8 {
		size := make([]byte, 4)
		if _, err := io.ReadFull(r, size); err != nil {
			t.Fatal(err)
		}
		list := make([]byte, binary.BigEndian.Uint32(size))
		if _, err := io.ReadFull(r, list); err != nil {
			t.Fatal(err)
		}
		lists = append(lists, strings.Split(string(list), ","))
	}
	return lists
}

// A scanner compares what a server offers with its version. The decoy must offer nothing that the real server doesn't,
// in the same order.
func TestOffersWhatOpenSSHDoes(t *testing.T) {
	const (
		// What OpenSSH 9.6p1 on Ubuntu 24.04 offers.
		kex = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256," +
			"ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512," +
			"diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com"
		hostKey = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
		cipher  = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
		mac     = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com," +
			"hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
		compression = "none,zlib@openssh.com"
	)
	// What the library doesn't have. If a new version of it does, offer that too and take it off this list.
	missing := []string{"sntrup761x25519-sha512@openssh.com", "diffie-hellman-group18-sha512", "ext-info-s",
		"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
		"umac-128@openssh.com", "zlib@openssh.com"}
	supported := ssh.SupportedAlgorithms()
	for _, name := range slices.Concat(supported.KeyExchanges, supported.MACs) {
		if slices.Contains(missing, name) {
			t.Errorf("the library has %s now, so the decoy can offer it", name)
		}
	}

	addr, hits := start(t)
	got := offered(t, addr)
	next(t, hits)
	for i, real := range []string{kex, hostKey, cipher, cipher, mac, mac, compression, compression} {
		want := slices.DeleteFunc(strings.Split(real, ","), func(name string) bool { return slices.Contains(missing, name) })
		if !slices.Equal(got[i], want) {
			t.Errorf("list %d:\ngot  %q\nwant %q", i, got[i], want)
		}
	}

	// The kinds of key it accepts are only sent once the connection is encrypted. ssh-rsa is one too many, so that the
	// decoy sees the keys of old clients.
	const keys = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com," +
		"sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
	if got := strings.Join(serverConfig(nil, nil).PublicKeyAuthAlgorithms, ","); got != keys {
		t.Errorf("kinds of key:\ngot  %s\nwant %s", got, keys)
	}
}

// Everything the decoy offers has to work, or a client that picks it never gets to log in.
func TestEveryAlgorithmWorks(t *testing.T) {
	addr, hits := start(t)
	try := func(config ssh.Config) {
		t.Helper()
		login(t, addr, &ssh.ClientConfig{Config: config, User: "root", Auth: []ssh.AuthMethod{ssh.Password("x")}})
		nextLogin(t, hits)
	}
	for _, name := range keyExchanges {
		try(ssh.Config{KeyExchanges: []string{name}})
	}
	for _, name := range ciphers {
		try(ssh.Config{Ciphers: []string{name}})
	}
	for _, name := range macs {
		try(ssh.Config{Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{name}})
	}
}

// fakeKey is a key that the library can't read. The client sends it anyway.
type fakeKey struct {
	kind string
	data []byte
}

func (k fakeKey) Type() string                        { return k.kind }
func (k fakeKey) Marshal() []byte                     { return k.data }
func (k fakeKey) Verify([]byte, *ssh.Signature) error { return nil }
func (k fakeKey) PublicKey() ssh.PublicKey            { return k }
func (k fakeKey) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return &ssh.Signature{Format: k.kind}, nil
}

// The library refuses these keys before the decoy gets to see them. The attempts still count.
func TestKeysTheLibraryCannotRead(t *testing.T) {
	addr, hits := start(t)
	good := newSigner(t)
	login(t, addr, &ssh.ClientConfig{User: "git", Auth: []ssh.AuthMethod{ssh.PublicKeys(
		fakeKey{"ssh-dss", []byte("a DSA key")}, good, fakeKey{ssh.KeyAlgoED25519, []byte("garbage")})}})
	for i, key := range [][]byte{{}, good.PublicKey().Marshal(), {}} {
		want := protocol.Login{Method: protocol.PublicKeyLogin, User: []byte("git"), PublicKey: key}
		if got := nextLogin(t, hits); !reflect.DeepEqual(got, want) {
			t.Errorf("attempt %d: got %+v, want %+v", i+1, got, want)
		}
	}
}

// RSA keys of old clients use SHA-1. A real server refuses those, and so does the decoy, but it wants to know the key.
func TestRecordsOldRSAKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	addr, hits := start(t)
	login(t, addr, &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(old)}})
	if got := nextLogin(t, hits).PublicKey; !bytes.Equal(got, signer.PublicKey().Marshal()) {
		t.Errorf("key = %x, want %x", got, signer.PublicKey().Marshal())
	}
}

// fakeMeta is a client that offers a username.
type fakeMeta struct{ ssh.ConnMetadata }

func (fakeMeta) User() string { return "root" }

// The library can refuse a key for another reason after the decoy has reported it. That's still one attempt.
func TestEveryKeyIsReportedOnce(t *testing.T) {
	var got []protocol.Login
	config := serverConfig(nil, func(l protocol.Login) { got = append(got, l) })
	key, other := newSigner(t).PublicKey(), errors.New("another reason")
	log := func(method string, err error) { config.AuthLogCallback(fakeMeta{}, method, err) }
	offer := func() {
		if _, err := config.PublicKeyCallback(fakeMeta{}, key); err != errRefused {
			t.Errorf("err = %v, want every key refused", err)
		}
	}
	log("none", ssh.ErrNoAuth)
	log("keyboard-interactive", other)
	offer()
	log("publickey", errRefused)
	log("publickey", errRefused) // The library remembers what the decoy said about this key.
	offer()
	log("publickey", other)
	if len(got) != 2 {
		t.Errorf("%d attempts reported, want 2", len(got))
	}
	log("publickey", other)
	if len(got) != 3 || len(got[2].PublicKey) != 0 || string(got[2].User) != "root" {
		t.Errorf("reported %+v, want one more attempt, without a key", got)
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
		for _, algorithm := range []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519} {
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
	if len(seen) != 4 || !bytes.Equal(seen[ssh.KeyAlgoRSASHA512], seen[ssh.KeyAlgoRSASHA256]) {
		t.Errorf("%d kinds of key, want 4, of which 2 are for the same RSA key", len(seen))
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
