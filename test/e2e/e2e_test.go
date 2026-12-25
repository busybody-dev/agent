//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// network is the Docker network of the test, with the hub at its gateway.
type network struct {
	name, gateway string
	hub           *hub
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	// Without a limit, a Docker that is stuck would hide everything that the tests know.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newNetwork(t *testing.T) *network {
	t.Helper()
	name := fmt.Sprintf("busybody-e2e-%d", time.Now().UnixNano())
	docker(t, "network", "create", name)
	t.Cleanup(func() { docker(t, "network", "rm", name) })
	gateway := docker(t, "network", "inspect", name, "--format", "{{(index .IPAM.Config 0).Gateway}}")
	return &network{name, gateway, newHub(t, gateway)}
}

// start starts a container that is removed after the test. If the test fails, it shows the log.
func start(t *testing.T, args ...string) string {
	t.Helper()
	id := docker(t, append([]string{"run", "--detach"}, args...)...)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("log of docker run %s:\n%s", strings.Join(args, " "), docker(t, "logs", id))
		}
		docker(t, "rm", "--force", "--volumes", id)
	})
	return id
}

const decoys = "ssh:22,tcp:5432,udp:161,http:8080"

// agent starts the image the way the docs say, and as strictly as possible: a read-only filesystem and no
// capabilities. The health check is the one in the image, but it runs every second. More options go in extra.
func (n *network) agent(t *testing.T, name string, extra ...string) string {
	t.Helper()
	args := []string{"--read-only", "--cap-drop", "ALL", "--health-interval", "1s", "--health-retries", "1",
		"--volume", n.hub.cert + ":/hub.crt:ro", "--env", "SSL_CERT_FILE=/hub.crt", "--env", "BUSYBODY_HUB=" + n.hub.url,
		"--env", "BUSYBODY_TOKEN=" + token, "--env", "BUSYBODY_NAME=" + name, "--env", "BUSYBODY_DECOYS=" + decoys}
	if !slices.Contains(extra, "--network") {
		args = append(args, "--network", n.name)
	}
	return start(t, append(append(args, extra...), os.Getenv("IMAGE"))...)
}

// helper returns what to pass to "docker run" to do a job of attack_test.go. It borrows the image, so that
// nothing else has to be downloaded.
func helper(t *testing.T, job, target, network string) []string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return []string{"--network", network, "--user", "0", "--no-healthcheck", "--volume", binary + ":/helper:ro", "--entrypoint", "/helper",
		"--env", "JOB=" + job, "--env", "TARGET=" + target, os.Getenv("IMAGE")}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 30 seconds for %s", what)
		}
	}
}

func (n *network) heartbeat(t *testing.T, agent string) event {
	t.Helper()
	waitFor(t, "the first heartbeat", func() bool { return len(n.hub.from(agent, "heartbeat")) > 0 })
	return n.hub.from(agent, "heartbeat")[0]
}

func health(t *testing.T, id string) string {
	t.Helper()
	return docker(t, "inspect", id, "--format", "{{.State.Health.Status}}")
}

func waitForHealth(t *testing.T, id, status string) {
	t.Helper()
	waitFor(t, "Docker to say "+status, func() bool { return health(t, id) == status })
}

// stop stops an agent, and checks that it does so by itself and in time.
func stop(t *testing.T, id string) {
	t.Helper()
	docker(t, "stop", "--time", "10", id)
	if code := docker(t, "inspect", id, "--format", "{{.State.ExitCode}}"); code != "0" {
		t.Errorf("the agent stopped with exit code %s", code)
	}
}

func TestDetects(t *testing.T) {
	for name, tt := range map[string]struct {
		options    []string
		packetMode bool
	}{
		"with-net-raw":    {[]string{"--cap-add", "NET_RAW"}, true},
		"without-net-raw": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newNetwork(t)
			id := n.agent(t, name, append(tt.options, "--env", "BUSYBODY_TAGS=env=test")...)
			beat := n.heartbeat(t, name)
			waitForHealth(t, id, "healthy")
			if hits := n.hub.from(name, "hit"); len(hits) != 0 {
				t.Errorf("%d hits before the attack: the health check must not touch a decoy", len(hits))
			}

			ip := docker(t, "inspect", id, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
			checkHeartbeat(t, beat, ip, tt.packetMode)
			open := strings.Fields(strings.ReplaceAll(docker(t, append([]string{"run", "--rm"}, helper(t, "ports", "", "container:"+id)...)...), " ", ":"))
			slices.Sort(open)
			if open = slices.Compact(open); !slices.Equal(open, []string{"tcp:22", "tcp:5432", "tcp:8080", "udp:161"}) {
				t.Errorf("open ports: %v, want the decoys and nothing else", open)
			}

			begin := time.Now()
			attacker := start(t, helper(t, "attack", ip, n.name)...)
			from := docker(t, "inspect", attacker, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
			if code := docker(t, "wait", attacker); code != "0" {
				t.Fatalf("the attack failed: %s", docker(t, "logs", attacker))
			}
			want := wantedHits(tt.packetMode)
			// The last one is what's counted for ICMP. The agent reports it after a minute, or when it stops.
			early := len(want)
			if tt.packetMode {
				early--
			}
			waitFor(t, "the hits", func() bool { return len(n.hub.from(name, "hit")) >= early })
			if took := time.Since(begin); took > 10*time.Second {
				t.Errorf("the hits took %s", took)
			}
			if status := health(t, id); status != "healthy" {
				t.Errorf("after the attack Docker says %s", status)
			}
			stop(t, id)
			checkHits(t, n.hub.from(name, "hit"), want, from, ip)
		})
	}
}

var isVersion = regexp.MustCompile(`^20\d\d\.[1-9]\d{2,3}\.(0|[1-9]\d{0,5})$`).MatchString

func checkHeartbeat(t *testing.T, b event, ip string, packetMode bool) {
	t.Helper()
	if !isVersion(b.Version) || b.Version != os.Getenv("VERSION") {
		t.Errorf("version = %q, want %q, without leading zeros", b.Version, os.Getenv("VERSION"))
	}
	if b.UptimeS == nil || b.DroppedHits == nil || *b.DroppedHits != 0 || b.Mode != "auto" || b.Address != ip ||
		b.PacketMode == nil || *b.PacketMode != packetMode || !slices.Equal(b.Tags, []string{"env=test"}) ||
		b.Warnings == nil || len(b.Warnings) != 0 {
		t.Errorf("wrong heartbeat: %+v", b)
	}
	want := []decoy{{"ssh", 22, "listening", ""}, {"tcp", 5432, "listening", ""}, {"udp", 161, "listening", ""}, {"http", 8080, "listening", ""}}
	if !slices.Equal(b.Decoys, want) {
		t.Errorf("decoys = %+v, want %+v", b.Decoys, want)
	}
}

// wantedHits returns a summary of every hit that the attack must cause.
func wantedHits(packetMode bool) []string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	login := func(user, password string) string {
		return fmt.Sprintf(`{"method":"password","password_b64":"%s","user_b64":"%s"}`, b64(password), b64(user))
	}
	want := []string{
		"listener tcp 22 ssh proven login=" + login("root", "toor"),
		"listener tcp 5432 tcp proven bytes_in=8 capture=" + b64("hello \x00\xff"),
		"listener tcp 8080 http proven login=" + login("admin", "hunter2"),
		"listener udp 161 udp claimed bytes_in=6 capture=" + b64("public"),
	}
	if packetMode {
		want = append(want,
			"packet tcp 22 ssh claimed", "packet tcp 5432 tcp claimed", "packet tcp 8080 http claimed") // The connections.
		for _, flags := range []string{"", " flags=[fin]", " flags=[]", " flags=[fin psh urg]"} { // The scans.
			want = append(want, "packet tcp 3389 - claimed scan"+flags, "packet tcp 161 - claimed scan"+flags,
				"packet tcp 5432 tcp claimed scan"+flags)
		}
		want = append(want, "packet icmp 0 - claimed count=1", "packet icmp 0 - claimed count=2")
	}
	return want
}

func checkHits(t *testing.T, hits []event, want []string, from, to string) {
	t.Helper()
	var got []string
	for _, h := range hits {
		if h.Source.IP != from || h.Dest.IP != to || h.Source.Claimed == nil || (h.Source.Port == 0) != (h.Dest.Proto == "icmp") {
			t.Errorf("wrong addresses: %+v", h)
			continue
		}
		s := fmt.Sprint(h.Via, " ", h.Dest.Proto, " ", h.Dest.Port)
		if h.Decoy == nil {
			s += " -"
		} else {
			s += " " + h.Decoy.Type
			if h.Decoy.Port != h.Dest.Port {
				t.Errorf("wrong decoy: %+v", h)
			}
		}
		s += map[bool]string{true: " claimed", false: " proven"}[*h.Source.Claimed]
		d := h.Detail
		if h.Via == "packet" {
			if d["ttl"] != 64. {
				t.Errorf("wrong TTL: %+v", h)
			}
			if h.Dest.Proto == "icmp" {
				s += fmt.Sprint(" count=", d["count"])
			} else if (d["bytes_in"] == 0.) != (d["flags"] == nil) || (d["window"] == float64(window)) != (h.Source.Port == scanFrom) {
				t.Errorf("wrong TCP packet: %+v", h)
			} else if h.Source.Port == scanFrom {
				s += " scan"
				if d["flags"] != nil {
					s += fmt.Sprint(" flags=", d["flags"])
				}
			}
		} else if d["login"] != nil {
			login, _ := json.Marshal(d["login"])
			s += " login=" + string(login)
			if raw, _ := base64.StdEncoding.DecodeString(fmt.Sprint(d["capture_b64"])); h.Dest.Port == 8080 &&
				(!strings.HasPrefix(string(raw), "GET /admin HTTP/1.1\r\n") || !strings.HasSuffix(string(raw), "\r\n\r\n") || d["bytes_in"] != float64(len(raw))) {
				t.Errorf("the request isn't complete: %q", raw)
			}
		} else {
			s += fmt.Sprintf(" bytes_in=%v capture=%v", d["bytes_in"], d["capture_b64"])
			if d["truncated"] != false || d["partial"] != nil || (d["duration_ms"] != nil) != (h.Dest.Proto == "tcp") {
				t.Errorf("wrong detail: %+v", h)
			}
		}
		got = append(got, s)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("hits:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Docker passes a SYN on through a published port, but not the packets of other scans, because they belong to no
// connection. If that changes, the docs have to change too.
func TestPublishedPorts(t *testing.T) {
	docsSay(t, "It doesn't see FIN, NULL and Xmas scans at all,\nbecause Docker doesn't pass them on.")
	n := newNetwork(t)
	id := n.agent(t, "published", "--cap-add", "NET_RAW", "--publish", n.gateway+":5432:5432")
	n.heartbeat(t, "published")
	attacker := start(t, helper(t, "scan", n.gateway, "bridge")...)
	if code := docker(t, "wait", attacker); code != "0" {
		t.Fatalf("the scan failed: %s", docker(t, "logs", attacker))
	}
	stop(t, id) // It first sends the hits it still has.
	hits := n.hub.from("published", "hit")
	if len(hits) != 1 || hits[0].Via != "packet" || hits[0].Dest.Port != 5432 || hits[0].Detail["flags"] != nil {
		t.Errorf("hits = %+v, want only the SYN", hits)
	}
}

// The hub gets a hit for a connection that is still open, and later the complete one. Both have the same ID, so that the
// hub can tell that they're the same hit.
func TestUpdatesHit(t *testing.T) {
	n := newNetwork(t)
	id := n.agent(t, "updates")
	n.heartbeat(t, "updates")
	ip := docker(t, "inspect", id, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
	const first, second = "GET / HTTP/1.1\r\n", "Host: x\r\n"
	conns := map[int]net.Conn{22: nil, 5432: nil, 8080: nil}
	for port := range conns {
		conn, err := net.Dial("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.WriteString(conn, first); err != nil {
			t.Fatal(err)
		}
		conns[port] = conn
	}
	for port, conn := range conns {
		waitFor(t, "the first hit", func() bool { return len(n.hub.sent("updates", port)) == 1 })
		if _, err := io.WriteString(conn, second); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		waitFor(t, "the complete hit", func() bool { return len(n.hub.sent("updates", port)) == 2 })
		hits := n.hub.sent("updates", port)
		for i, want := range []struct {
			partial any
			bytes   string
		}{{true, first}, {nil, first + second}} {
			d := hits[i].Detail
			if d["partial"] != want.partial || d["capture_b64"] != base64.StdEncoding.EncodeToString([]byte(want.bytes)) {
				t.Errorf("port %d: hit %d is %+v", port, i+1, hits[i])
			}
		}
		if hits[0].ID != hits[1].ID {
			t.Errorf("port %d: the ID changed from %s to %s", port, hits[0].ID, hits[1].ID)
		}
	}
}

// The agent must start under every restriction that people put on containers.
func TestRestrictions(t *testing.T) {
	n := newNetwork(t)
	for name, tt := range map[string]struct {
		options    []string
		packetMode bool
	}{
		"docker-defaults": {[]string{"--cap-add", "NET_RAW", "--cap-add", "CHOWN", "--read-only=false"}, true},
		// Kubernetes calls this one allowPrivilegeEscalation: false.
		"no-new-privileges": {[]string{"--cap-add", "NET_RAW", "--security-opt", "no-new-privileges"}, true},
		"root":              {[]string{"--cap-add", "NET_RAW", "--user", "0"}, true},
		"other-user":        {[]string{"--cap-add", "NET_RAW", "--user", "12345:12345"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := n.agent(t, name, tt.options...)
			beat := n.heartbeat(t, name)
			if *beat.PacketMode != tt.packetMode || len(beat.Warnings) != 0 {
				t.Errorf("packet mode is %v with warnings %q, want %v without", *beat.PacketMode, beat.Warnings, tt.packetMode)
			}
			waitForHealth(t, id, "healthy")
			stop(t, id)
		})
	}
}

// A stuck agent is the only reason to be unhealthy.
func TestUnhealthyWhenStuck(t *testing.T) {
	n := newNetwork(t)
	id := n.agent(t, "stuck")
	waitForHealth(t, id, "healthy")
	docker(t, "kill", "--signal", "STOP", id)
	waitForHealth(t, id, "unhealthy")
	docker(t, "kill", "--signal", "CONT", id)
	waitForHealth(t, id, "healthy")
}

// A restart fixes none of these, and loses the hits that are waiting.
func TestStaysHealthy(t *testing.T) {
	n := newNetwork(t)
	holder := start(t, helper(t, "hold", "", n.name)...)
	waitFor(t, "the port to be taken", func() bool { return docker(t, "logs", holder) == "holding" })
	for name, options := range map[string][]string{
		"port-taken":      {"--network", "container:" + holder},
		"token-rejected":  {"--env", "BUSYBODY_TOKEN=" + badToken},
		"hub-unreachable": {"--env", "BUSYBODY_HUB=https://" + n.gateway + ":1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			id := n.agent(t, name, options...)
			if name != "hub-unreachable" {
				beat := n.heartbeat(t, name)
				failed := slices.Contains(beat.Decoys, decoy{"tcp", 5432, "failed", "address in use"})
				if failed != (name == "port-taken") {
					t.Errorf("decoys = %+v", beat.Decoys)
				}
			}
			waitFor(t, "4 health checks", func() bool {
				codes := strings.Fields(docker(t, "inspect", id, "--format", "{{range .State.Health.Log}}{{.ExitCode}} {{end}}"))
				if slices.ContainsFunc(codes, func(c string) bool { return c != "0" }) {
					t.Fatalf("a health check failed: %v", codes)
				}
				return len(codes) >= 4
			})
			if running := docker(t, "inspect", id, "--format", "{{.State.Running}} {{.RestartCount}}"); running != "true 0" {
				t.Errorf("running and restarts: %s", running)
			}
		})
	}
}

// The image holds only the agent and what it needs, and doesn't run as root.
func TestImage(t *testing.T) {
	image := os.Getenv("IMAGE")
	id := docker(t, "create", image)
	t.Cleanup(func() { docker(t, "rm", id) })
	out, err := exec.Command("sh", "-c", `docker export "$0" | tar --list --verbose`, id).Output()
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line) // The type and mode, owner, size, date, time and name.
		// Docker adds empty files of its own, such as /etc/hosts.
		if fields[0][0] != 'd' && fields[2] != "0" {
			files = append(files, fields[5])
		}
	}
	slices.Sort(files)
	if want := []string{"etc/ssl/certs/ca-certificates.crt", "usr/local/bin/busybody-agent"}; !slices.Equal(files, want) {
		t.Errorf("files = %q, want %q", files, want)
	}
	// The wrong kind would still run on a machine that can imitate other processors.
	if arch := docker(t, "image", "inspect", image, "--format", "{{.Architecture}}"); arch != runtime.GOARCH {
		t.Errorf("the image is for %s, and this machine is %s", arch, runtime.GOARCH)
	}
	if user := docker(t, "image", "inspect", image, "--format", "{{.Config.User}}"); user != "65532:65532" {
		t.Errorf("the image runs as %q", user)
	}
}
