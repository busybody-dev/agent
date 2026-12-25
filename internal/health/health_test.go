package health

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestWatch(t *testing.T) {
	for name, tt := range map[string]struct {
		promises map[string]time.Duration
		stuck    string
		after    time.Duration
	}{
		"nothing to watch":   {nil, "", time.Hour},
		"stuck":              {map[string]time.Duration{"a": 0}, "a", 70 * time.Second},
		"stuck in a minute":  {map[string]time.Duration{"a": time.Minute}, "a", 130 * time.Second},
		"one of two":         {map[string]time.Duration{"a": time.Hour, "b": 0}, "b", 70 * time.Second},
		"two at once":        {map[string]time.Duration{"b": 0, "a": 0}, "a", 70 * time.Second},
		"a very long time":   {map[string]time.Duration{"a": 24 * time.Hour}, "", time.Hour},
		"part of a interval": {map[string]time.Duration{"a": time.Second}, "a", 70 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			m := NewMonitor()
			for part, within := range tt.promises {
				m.Promise(part, within)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
			defer cancel()
			begin := time.Now()
			if got := m.Watch(ctx); got != tt.stuck || time.Since(begin) != tt.after {
				t.Errorf("%s: stuck = %q after %v, want %q after %v", name, got, time.Since(begin), tt.stuck, tt.after)
			}
			want := healthy
			if tt.stuck != "" {
				want = "the agent is stuck: " + tt.stuck
			}
			if got := m.answer(); got != want {
				t.Errorf("%s: answer = %q, want %q", name, got, want)
			}
		})
	}
}

// A part that keeps its promise, even a bit late, isn't stuck.
func TestPromisesThatAreKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewMonitor()
		ctx, cancel := context.WithCancel(t.Context())
		var part sync.WaitGroup
		part.Go(func() {
			for ctx.Err() == nil {
				m.Promise("a", time.Minute)
				time.Sleep(100 * time.Second)
			}
		})
		time.AfterFunc(24*time.Hour, cancel)
		if got := m.Watch(ctx); got != "" {
			t.Errorf("stuck = %q", got)
		}
		part.Wait()
	})
}

// After a pause, such as "docker pause", the clock has moved but the agent has done nothing wrong.
func TestPause(t *testing.T) {
	m := NewMonitor()
	m.Promise("a", time.Minute)
	for range 3 {
		if got := m.look(); got != "" { // However much time passed, it's only one look.
			t.Errorf("stuck = %q", got)
		}
	}
}

// place returns an address for the healthcheck command that no other test uses, not even one in another run.
func place(t *testing.T) string { return fmt.Sprintf("@%s %d", t.Name(), os.Getpid()) }

// serve answers health checks for m, and returns the address.
func serve(t *testing.T, m *Monitor) string {
	t.Helper()
	address := place(t)
	socket, err := Listen(address)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Answer(socket)
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		<-done
	})
	return address
}

func TestCheck(t *testing.T) {
	m := NewMonitorEvery(time.Hour)
	address := serve(t, m)
	for range 3 {
		if err := Check(address); err != nil {
			t.Errorf("Check() = %v", err)
		}
	}
	m.Promise("a", 0)
	for m.look() == "" {
	}
	if err := Check(address); err == nil || err.Error() != "the agent is stuck: a" {
		t.Errorf("Check() = %v, want it to say what's stuck", err)
	}
}

func TestCheckWithoutAnAgent(t *testing.T) {
	if err := Check(place(t)); err == nil || err.Error() != "no agent is running here" {
		t.Errorf("Check() = %v", err)
	}
}

func TestCheckWithoutAnAnswer(t *testing.T) {
	socket, err := Listen(place(t)) // Nothing reads from it.
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if err := check(place(t), 50*time.Millisecond); err == nil || err.Error() != "the agent doesn't answer" {
		t.Errorf("Check() = %v", err)
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("it took %v", took)
	}

	// The socket holds a limited number of questions. After that, even asking takes too long. One program can
	// only ask so many, so several do.
	for full := false; !full; {
		conn, err := net.Dial("unixgram", place(t))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
		_, err = conn.Write([]byte("?"))
		full = err != nil
		for err == nil {
			_, err = conn.Write([]byte("?"))
		}
	}
	if err := check(place(t), 50*time.Millisecond); err == nil || err.Error() != "the agent doesn't answer" {
		t.Errorf("Check() = %v", err)
	}
	_ = socket.Close()
}

// Others on the same machine can ask too. Whatever they do, the next check must still get its answer.
func TestStrangeQuestions(t *testing.T) {
	address := serve(t, NewMonitor())
	server := &net.UnixAddr{Net: "unixgram", Name: address}
	anonymous, err := net.DialUnix("unixgram", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = anonymous.Close() }()
	silent, err := net.DialUnix("unixgram", &net.UnixAddr{Net: "unixgram", Name: address + " silent"}, server)
	if err != nil {
		t.Fatal(err)
	}
	for _, question := range []string{"", "?", strings.Repeat("x", 10000)} {
		for _, conn := range []*net.UnixConn{anonymous, silent} {
			if _, err := conn.Write([]byte(question)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = silent.Close()
	if err := Check(address); err != nil {
		t.Errorf("Check() = %v", err)
	}
}

// Someone who asks and never reads the answers can't hold up the agent.
func TestAnswersThatNobodyReads(t *testing.T) {
	address := serve(t, NewMonitor())
	greedy, err := Listen(address + " greedy") // Linux only limits the queue of a socket that isn't connected.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = greedy.Close() }()
	limit, err := os.ReadFile("/proc/sys/net/unix/max_dgram_qlen")
	if err != nil {
		t.Fatal(err)
	}
	var queue int
	if _, err := fmt.Sscan(string(limit), &queue); err != nil {
		t.Fatal(err)
	}
	// All waiting answers together can only use so much memory, so there's a limit to how greedy this can be.
	for range min(queue, 100) + 2 {
		if _, err := greedy.WriteToUnix([]byte("?"), &net.UnixAddr{Net: "unixgram", Name: address}); err != nil {
			t.Fatal(err)
		}
	}
	if err := Check(address); err != nil {
		t.Errorf("Check() = %v", err)
	}
}

// An attack can use up all file handles. That's not a reason to restart the agent.
func TestAnswersWithoutFileHandles(t *testing.T) {
	address := serve(t, NewMonitor())
	local := &net.UnixAddr{Net: "unixgram", Name: address + " client"}
	conn, err := net.DialUnix("unixgram", local, &net.UnixAddr{Net: "unixgram", Name: address})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &before); err != nil {
		t.Fatal(err)
	}
	none := before
	none.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &none); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &before) }()
	if f, err := os.Open("/proc/self/stat"); err == nil {
		_ = f.Close()
		t.Fatal("there are still file handles")
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("?")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != healthy {
		t.Errorf("answer = %q, %v", buf[:n], err)
	}
}

func TestAnswerOnAClosedSocket(t *testing.T) {
	NewMonitor().Answer(&net.UnixConn{}) // It returns instead of crashing.
}

func TestAddress(t *testing.T) {
	if got := Address(); !strings.HasPrefix(got, "@busybody-agent mnt:[") || got != Address() {
		t.Errorf("Address() = %q", got)
	}
	// Without /proc, the agent and the healthcheck command still have to agree.
	if got := address("/does/not/exist"); got != "@busybody-agent " {
		t.Errorf("address = %q", got)
	}
}
