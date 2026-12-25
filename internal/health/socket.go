package health

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

const (
	healthy    = "ok"
	maxMessage = 256
	// answerTime is how long the healthcheck command waits for an answer.
	answerTime = 5 * time.Second
	// retryTime is how long it waits before it asks again, if the agent had no room for the question.
	retryTime = 50 * time.Millisecond
)

// Address returns where the agent answers the healthcheck command: an abstract Unix socket. That's a name in
// memory, so it needs no port and no file, and nothing outside the machine can reach it.
//
// Containers can share a network, and then they share these names too. Each container has its own view of the
// disk, so the number of that view keeps their agents apart.
func Address() string { return address("/proc/self/ns/mnt") }

func address(link string) string {
	id, _ := os.Readlink(link) // If this doesn't work, it doesn't for the healthcheck command either.
	return "@busybody-agent " + id
}

// Listen opens the socket for Answer.
func Listen(address string) (*net.UnixConn, error) {
	return net.ListenUnixgram("unixgram", &net.UnixAddr{Net: "unixgram", Name: address})
}

// Answer answers healthcheck commands until the socket is closed. It uses no file handles, so it still works
// when an attack on the decoys has used them all.
func (m *Monitor) Answer(socket *net.UnixConn) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 1)
	for {
		_, from, err := socket.ReadFromUnix(buf)
		if err != nil {
			return
		}
		if from == nil {
			continue // There is nowhere to send the answer.
		}
		// Whoever asks may never read the answer, and must not hold up the next one. So this doesn't wait for
		// room: if there is none, the answer is lost.
		_ = raw.Write(func(fd uintptr) bool {
			_ = syscall.Sendto(int(fd), []byte(m.answer()), syscall.MSG_DONTWAIT, &syscall.SockaddrUnix{Name: from.Name})
			return true
		})
	}
}

// Check asks the agent that answers at address whether it works. It returns nil if so.
func Check(address string) error { return check(address, answerTime) }

// check never connects its socket: some Ubuntu kernels freeze the whole machine when a container writes to a
// connected one (CVE-2026-99848). It names the agent in every message instead.
func check(address string, wait time.Duration) error {
	conn, err := Listen(fmt.Sprintf("%s healthcheck %d", address, os.Getpid()))
	if err != nil {
		return fmt.Errorf("can't ask the agent: %w", err)
	}
	defer func() { _ = conn.Close() }()
	end := time.Now().Add(wait)
	_ = conn.SetReadDeadline(end)
	for {
		// If the agent has no room for the question, Linux doesn't say when it does. So this keeps trying.
		_ = conn.SetWriteDeadline(time.Now().Add(retryTime))
		_, err := conn.WriteToUnix([]byte("?"), &net.UnixAddr{Net: "unixgram", Name: address})
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return errors.New("no agent is running here")
		}
		if time.Now().After(end) {
			return errors.New("the agent doesn't answer")
		}
	}
	buf := make([]byte, maxMessage)
	for {
		n, from, err := conn.ReadFromUnix(buf)
		if err != nil {
			return errors.New("the agent doesn't answer")
		}
		if from == nil || from.Name != address {
			continue // Someone else sent this.
		}
		if answer := string(buf[:n]); answer != healthy {
			return errors.New(answer)
		}
		return nil
	}
}
