package command

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

const token = "bb_agt_7Kq2xV9mN4pLr8Tz"

func TestDoesNotStart(t *testing.T) {
	good := []string{"BUSYBODY_TOKEN=" + token, "BUSYBODY_DECOYS=tcp:1"}
	for name, tt := range map[string]struct {
		args, environ []string
		want          []string
	}{
		"an argument":    {[]string{"--port=1"}, good, []string{"only argument", "/etc/busybody/busybody.yaml"}},
		"two arguments":  {[]string{"healthcheck", "x"}, good, []string{"only argument"}},
		"wrong settings": {nil, []string{"BUSYBODY_TOKEN=" + token, "BUSYBODY_TYPO=1", "BUSYBODY_MODE=x"}, []string{"BUSYBODY_TYPO", "BUSYBODY_MODE", "decoys"}},
	} {
		var out bytes.Buffer
		if code := Run(tt.args, tt.environ, "", &out); code != 1 {
			t.Errorf("%s: exit code %d, want 1", name, code)
		}
		for _, want := range append(tt.want, "Error: ") {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: %q isn't in the output: %s", name, want, out.String())
			}
		}
		if strings.Contains(out.String(), token) {
			t.Errorf("%s: the output has the token in it", name)
		}
	}
}

// Docker and Kubernetes stop a container with SIGTERM, and a person with Ctrl-C.
// It also passes the health check, although its hub can't be reached.
func TestStopsWhenAsked(t *testing.T) {
	for _, signal := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		started, out := io.Pipe()
		code := make(chan int, 1)
		environ := []string{"BUSYBODY_TOKEN=" + token, "BUSYBODY_DECOYS=udp:19417", "BUSYBODY_NAME=fake-db-01", "BUSYBODY_HUB=https://127.0.0.1:1", "BUSYBODY_TYPO=1"}
		go func() {
			code <- Run(nil, environ, "2026.1225.1", out)
			_ = out.Close()
		}()
		var said string
		buf := make([]byte, 1024)
		asked := false
		for {
			n, err := started.Read(buf)
			said += string(buf[:n])
			if err != nil {
				break
			}
			if !asked && strings.Contains(said, "is listening") {
				asked = true
				var out bytes.Buffer
				if code := Run([]string{"healthcheck"}, nil, "", &out); code != 0 || out.Len() != 0 {
					t.Errorf("healthcheck: exit code %d and output %q, want 0 and nothing", code, out.String())
				}
				self, err := os.FindProcess(os.Getpid())
				if err != nil {
					t.Fatal(err)
				}
				if err := self.Signal(signal); err != nil {
					t.Fatal(err)
				}
			}
		}
		select {
		case c := <-code:
			if c != 0 {
				t.Errorf("%v: exit code %d, want 0", signal, c)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the agent didn't stop")
		}
		for _, want := range []string{"version=2026.1225.1", "name=fake-db-01", "hub=https://127.0.0.1:1", "level=WARN", "BUSYBODY_TYPO", "The agent stopped."} {
			if !strings.Contains(said, want) {
				t.Errorf("%v: the output doesn't say %q: %s", signal, want, fmt.Sprint(said))
			}
		}
	}
}

func TestHealthcheckWithoutAnAgent(t *testing.T) {
	var out bytes.Buffer
	if code := Run([]string{"healthcheck"}, nil, "", &out); code != 1 || out.String() != "Error: no agent is running here\n" {
		t.Errorf("exit code %d and output %q", code, out.String())
	}
}
