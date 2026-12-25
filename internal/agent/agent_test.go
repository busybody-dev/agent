package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/decoy"
	"github.com/busybody-dev/agent/internal/health"
	"github.com/busybody-dev/agent/internal/protocol"
)

// These tests run the whole agent: real decoys, and the real sender with a real HTTPS server as the hub.

const token = "bb_agt_7Kq2xV9mN4pLr8Tz"

// Go reads the trusted certificates only once in the life of a program, so the one of the test servers is
// added before anything else. All test servers have the same one.
func TestMain(m *testing.M) {
	server := httptest.NewTLSServer(nil)
	server.Close()
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		panic(err)
	}
	path := filepath.Join(dir, "certificate.pem")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, certificate, 0o600); err != nil {
		panic(err)
	}
	_ = os.Setenv("SSL_CERT_FILE", path)
	m.Run()
	_ = os.RemoveAll(dir)
}

// event holds the parts of an event that these tests look at.
type event struct {
	Event  string
	Agent  string
	Mode   string
	Tags   []string
	Decoys []map[string]any
	Decoy  struct{ Type string }
	Detail struct {
		Bytes   []byte `json:"capture_b64"`
		Partial bool
		Login   map[string]any
	}
}

// freePort returns a port that nothing uses. It's below the ones that the operating system hands out, so that
// no other test gets it in the meantime.
func freePort(t *testing.T) uint16 {
	t.Helper()
	for range 100 {
		port := uint16(20000 + rand.IntN(10000))
		tcp, err := net.Listen("tcp", fmt.Sprint(":", port))
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", fmt.Sprint(":", port))
		_ = tcp.Close()
		if err != nil {
			continue
		}
		_ = udp.Close()
		return port
	}
	t.Fatal("no free port")
	return 0
}

// place returns an address for the healthcheck command that no other test uses, not even one in another run.
func place(t *testing.T) string { return fmt.Sprintf("@%s %d", t.Name(), os.Getpid()) }

// runHere runs an agent that answers the healthcheck command in a place of its own, because the tests of other
// packages run agents at the same time.
func runHere(ctx context.Context, t *testing.T, cfg config.Config, logged io.Writer) error {
	return runWith(ctx, t, cfg, logged, 20000)
}

// runWith is runHere for an agent that can open this many files.
func runWith(ctx context.Context, t *testing.T, cfg config.Config, logged io.Writer, files uint64) error {
	return run(ctx, cfg, "2026.1225.1", slog.New(slog.NewTextHandler(logged, nil)),
		parts{health.NewMonitor(), place(t), stopTime, openPackets, files})
}

func local(port uint16) string { return fmt.Sprint("127.0.0.1:", port) }

func TestAgent(t *testing.T) {
	events := make(chan event, 100)
	hub := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("wrong token")
		}
		if body[0] != '[' {
			body = []byte("[" + string(body) + "]")
		}
		var batch []event
		if err := json.Unmarshal(body, &batch); err != nil {
			t.Error(err)
		}
		time.Sleep(50 * time.Millisecond) // A real hub isn't instant either.
		for _, e := range batch {
			events <- e
		}
	}))
	defer hub.Close()

	taken, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	takenPort := uint16(taken.Addr().(*net.TCPAddr).Port)

	sshPort, tcpPort, udpPort, httpPort := freePort(t), freePort(t), freePort(t), freePort(t)
	cfg := config.Config{
		Token: config.NewSecret(token), Hub: hub.URL, Name: "fake-db-01", Tags: []string{"env=test"}, Mode: config.ModeListener,
		Decoys: []config.Decoy{
			{Type: config.TCP, Port: takenPort}, // First, because the others must still work.
			{Type: config.SSH, Port: sshPort}, {Type: config.TCP, Port: tcpPort},
			{Type: config.UDP, Port: udpPort}, {Type: config.HTTP, Port: httpPort},
		},
	}
	var logged bytes.Buffer
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- runHere(ctx, t, cfg, &logged) }()

	next := func() event {
		t.Helper()
		select {
		case e := <-events:
			if e.Agent != "fake-db-01" {
				t.Errorf("agent = %q", e.Agent)
			}
			return e
		case <-time.After(10 * time.Second):
			t.Fatal("nothing arrived at the hub")
			return event{}
		}
	}

	beat := next()
	if err := health.Check(place(t)); err != nil {
		t.Errorf("a failed decoy isn't a reason to restart, but the health check says: %v", err)
	}
	decoys := []map[string]any{
		{"type": "tcp", "port": float64(takenPort), "status": "failed", "error": "address in use"},
		{"type": "ssh", "port": float64(sshPort), "status": "listening"},
		{"type": "tcp", "port": float64(tcpPort), "status": "listening"},
		{"type": "udp", "port": float64(udpPort), "status": "listening"},
		{"type": "http", "port": float64(httpPort), "status": "listening"},
	}
	if beat.Event != "heartbeat" || beat.Mode != "listener" || !reflect.DeepEqual(beat.Tags, cfg.Tags) ||
		!reflect.DeepEqual(beat.Decoys, decoys) {
		t.Errorf("wrong heartbeat: %+v", beat)
	}

	hitFrom := func(typ, bytes string, login map[string]any) {
		t.Helper()
		e := next()
		got := e.Detail.Bytes
		if e.Event != "hit" || e.Decoy.Type != typ || e.Detail.Partial || !strings.HasPrefix(string(got), bytes) ||
			!reflect.DeepEqual(e.Detail.Login, login) {
			t.Errorf("got %+v with bytes %q, want a complete %s hit with %q and login %v", e, got, typ, bytes, login)
		}
	}
	login := map[string]any{"method": "password", "user_b64": "cm9vdA==", "password_b64": "aHVudGVyMg=="} // root and hunter2

	_, err = ssh.Dial("tcp", local(sshPort), &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password("hunter2")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err == nil {
		t.Error("the ssh decoy let someone in")
	}
	hitFrom("ssh", "", login)

	send := func(network string, port uint16, text string) net.Conn {
		t.Helper()
		conn, err := net.Dial(network, local(port))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	_ = send("tcp", tcpPort, "hello tcp").Close()
	hitFrom("tcp", "hello tcp", nil)
	_ = send("udp", udpPort, "hello udp").Close()
	hitFrom("udp", "hello udp", nil)

	request, err := http.NewRequest("GET", "http://"+local(httpPort)+"/admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("root", "hunter2")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("the http decoy answered %d", response.StatusCode)
	}
	hitFrom("http", "GET /admin HTTP/1.1\r\n", login)

	// Stopping ends an open connection. What it had sent must still arrive.
	open := send("tcp", tcpPort, "last words")
	defer func() { _ = open.Close() }()
	time.Sleep(200 * time.Millisecond) // Until the decoy has read it.
	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("Run() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent didn't stop")
	}
	if len(events) == 0 { // The program ends here, so anything sent later would be lost.
		t.Fatal("the agent stopped before its last hit was sent")
	}
	hitFrom("tcp", "last words", nil)
	if len(events) != 0 {
		t.Errorf("%d events too many", len(events))
	}
	for _, port := range []uint16{sshPort, tcpPort, httpPort} {
		if conn, err := net.Dial("tcp", local(port)); err == nil {
			_ = conn.Close()
			t.Errorf("port %d is still open", port)
		}
	}
	for _, secret := range []string{token, "hunter2", "hello", "last words"} {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("the log has %q in it: %s", secret, logged.String())
		}
	}
	if n := strings.Count(logged.String(), "level=ERROR"); n != 1 || !strings.Contains(logged.String(), "The agent stopped.") {
		t.Errorf("wrong log: %s", logged.String())
	}
}

// A hub that doesn't work must not stop the decoys, or the agent from stopping.
func TestAgentWithoutAHub(t *testing.T) {
	port := freePort(t)
	cfg := config.Config{Token: config.NewSecret(token), Hub: "https://127.0.0.1:1", Name: "fake-db-01",
		Decoys: []config.Decoy{{Type: config.TCP, Port: port}}}
	logged := &safeBuffer{}
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- runHere(ctx, t, cfg, logged) }()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(logged.String(), "can't be reached"); {
		if time.Now().After(deadline) {
			t.Fatalf("the log says %s", logged)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := health.Check(place(t)); err != nil {
		t.Errorf("an unreachable hub isn't a reason to restart, but the health check says: %v", err)
	}
	conn, err := net.Dial("tcp", local(port))
	if err != nil {
		t.Fatalf("the decoy doesn't work: %v", err)
	}
	_ = conn.Close()
	stop()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("Run() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent didn't stop")
	}
}

func TestAgentThatCannotStart(t *testing.T) {
	if err := Run(t.Context(), config.Config{Hub: "https://\x00"}, "", slog.New(slog.DiscardHandler)); err == nil {
		t.Error("no error")
	}
}

// deafDecoy never stops, not even when it's told to.
type deafDecoy struct{ started chan struct{} }

func (d deafDecoy) Serve(context.Context, func(protocol.Hit), func(error)) error {
	close(d.started)
	select {}
}

func (deafDecoy) Dropped() (int, error) { return 0, nil }

// An agent that's stuck must end by itself, even if the stuck part can't be stopped. Otherwise nothing restarts it.
func TestStuckAgent(t *testing.T) {
	const deaf = "deaf"
	defer delete(listeners, deaf)
	for name, tt := range map[string]struct {
		typ   config.DecoyType
		stuck string
		want  string
	}{
		"a part is stuck":                  {config.TCP, "a test part", "Stuck part: a test part"},
		"a part is stuck and can't stop":   {deaf, "a test part", "Stuck part: a test part"},
		"nothing is stuck until the end":   {deaf, "", "Stuck part: stopping"},
		"nothing is stuck, stops normally": {config.TCP, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			started := make(chan struct{})
			listeners[deaf] = func(uint16) (decoy.Decoy, error) { return deafDecoy{started}, nil }
			cfg := config.Config{Token: config.NewSecret(token), Hub: "https://127.0.0.1:1",
				Decoys: []config.Decoy{{Type: tt.typ, Port: freePort(t)}}}
			monitor := health.NewMonitorEvery(time.Millisecond)
			if tt.stuck != "" {
				monitor.Promise(tt.stuck, 0)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.stuck == "" {
				go func() {
					if tt.typ == deaf {
						<-started
					}
					cancel()
				}()
			}
			done := make(chan error, 1)
			go func() {
				done <- run(ctx, cfg, "", slog.New(slog.DiscardHandler), parts{monitor, place(t), 200 * time.Millisecond, openPackets, 20000})
			}()
			select {
			case err := <-done:
				if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
					t.Errorf("err = %v, want %q", err, tt.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the agent didn't end")
			}
		})
	}
}

// Without the healthcheck command the agent still works, but it has to say so.
func TestHealthcheckAddressInUse(t *testing.T) {
	socket, err := health.Listen(place(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socket.Close() }()
	beat := firstHeartbeat(t, config.Config{Warnings: []string{"a typo"}})
	if want := []string{"a typo", "The healthcheck command doesn't work for this agent: address in use"}; !reflect.DeepEqual(beat.Warnings, want) {
		t.Errorf("warnings = %q, want %q", beat.Warnings, want)
	}
}

// firstHeartbeat runs an agent until its first heartbeat, and returns that.
func firstHeartbeat(t *testing.T, cfg config.Config) protocol.Heartbeat {
	t.Helper()
	return firstHeartbeatWith(t, cfg, 20000)
}

// firstHeartbeatWith is firstHeartbeat for an agent that can open this many files.
func firstHeartbeatWith(t *testing.T, cfg config.Config, files uint64) protocol.Heartbeat {
	t.Helper()
	beats := make(chan protocol.Heartbeat, 10)
	hub := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var beat protocol.Heartbeat
		if err := json.NewDecoder(r.Body).Decode(&beat); err == nil && beat.Event == "heartbeat" {
			beats <- beat
		}
	}))
	defer hub.Close()
	cfg.Token, cfg.Hub = config.NewSecret(token), hub.URL
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	logged := &safeBuffer{}
	done := make(chan error, 1)
	go func() { done <- runWith(ctx, t, cfg, logged, files) }()
	var beat protocol.Heartbeat
	select {
	case beat = <-beats:
	case <-time.After(10 * time.Second):
		t.Fatalf("no heartbeat. The log says %s", logged)
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
	return beat
}

// Every type that can be configured must exist, or the agent would crash at startup.
func TestEveryDecoyTypeCanBeOpened(t *testing.T) {
	for _, typ := range []config.DecoyType{config.SSH, config.TCP, config.UDP, config.HTTP} {
		s := newSupervisor(config.Decoy{Type: typ, Port: freePort(t)}, listeners[typ], decoy.MaxConns, slog.New(slog.DiscardHandler))
		s.open()
		if status, _, _ := s.status(); status.Status != "listening" || status.Type != string(typ) {
			t.Errorf("%s: %+v", typ, status)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		s.run(ctx, nil)
	}
}

// safeBuffer is a buffer that can be read while the agent writes to it.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
