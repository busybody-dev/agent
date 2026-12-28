//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// These tests run the examples in the docs as they are, on the built image. So an example that stops working stops
// the release.

// examples has a part of every example in the docs, to recognise it by.
var examples = map[string][]string{
	"README.md":             {runDocker, verify},
	"docs/install.md":       {runDocker, macvlan, compose, helmValues, helmInstall, secret, manifest, flatcar, butane, logs, login, nmap},
	"docs/configuration.md": {configFile, variables, probe},
}

const (
	runDocker   = "docker run --detach"
	macvlan     = "--driver macvlan"
	compose     = "services:"
	helmValues  = "\ndecoys:"
	helmInstall = "helm upgrade --install"
	secret      = "kubectl create secret"
	manifest    = "kind: Deployment"
	flatcar     = "variant: flatcar"
	butane      = "coreos/butane"
	logs        = "docker logs"
	configFile  = "token: ${BUSYBODY_TOKEN}"
	variables   = "BUSYBODY_TOKEN=<your token>\n"
	probe       = "livenessProbe:"
	login       = "ssh test@"
	nmap        = "sudo nmap"
	verify      = "cosign verify "
)

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func codeBlocks(t *testing.T, file string) []string {
	t.Helper()
	var blocks []string
	for _, m := range regexp.MustCompile("(?ms)^```[a-z]+\n(.*?)^```$").FindAllStringSubmatch(read(t, file), -1) {
		blocks = append(blocks, m[1])
	}
	return blocks
}

func TestDocsHaveNoOtherExamples(t *testing.T) {
	for file, parts := range examples {
		blocks := codeBlocks(t, file)
		if len(blocks) != len(parts) {
			t.Errorf("%s has %d examples, and %d are tested. Add a test for the new one", file, len(blocks), len(parts))
		}
		for _, part := range parts {
			example(t, file, part)
		}
	}
	if example(t, "README.md", runDocker) != example(t, "docs/install.md", runDocker) {
		t.Error("README.md and docs/install.md start the agent in different ways")
	}
	unindent := regexp.MustCompile(`(?m)^ +`)
	if !strings.Contains(unindent.ReplaceAllString(example(t, "docs/install.md", manifest), ""),
		unindent.ReplaceAllString(example(t, "docs/configuration.md", probe), "")) {
		t.Error("docs/configuration.md and docs/install.md have different liveness probes")
	}
}

// used returns the text in this file that the tests use, without the comments and without what docsSay only looks up in
// the docs.
func used(t *testing.T) string {
	t.Helper()
	file, err := parser.ParseFile(gotoken.NewFileSet(), "docs_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	ast.Inspect(file, func(n ast.Node) bool {
		if statement, ok := n.(*ast.ExprStmt); ok {
			if call, ok := statement.X.(*ast.CallExpr); ok {
				if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "docsSay" {
					return false
				}
			}
		}
		if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == gotoken.STRING {
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, text)
		}
		return true
	})
	return strings.Join(all, "\n")
}

// Commands and options can also be inside the text. Each must be part of an example, or be used by a test in this file.
func TestDocsHaveNoOtherCommands(t *testing.T) {
	inText := regexp.MustCompile("`((?:docker|kubectl|helm|ssh|sudo|cosign|busybody-agent) [^`]+|--[^`]+)`")
	for file := range examples {
		tested := used(t) + strings.Join(codeBlocks(t, file), "")
		for _, m := range inText.FindAllStringSubmatch(read(t, file), -1) {
			if !strings.Contains(tested, m[1]) {
				t.Errorf("%s says %q, which has no test", file, m[1])
			}
		}
	}
}

// Some tests only run after a release. A change to the docs that breaks one must fail before that.
func TestDocsHaveWhatIsTested(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		file, err := parser.ParseFile(gotoken.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if function, ok := call.Fun.(*ast.Ident); !ok || function.Name != "docsSay" {
				return true
			}
			literal, ok := call.Args[1].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s has a docsSay without a plain string, so this test can't check it", name)
				return true
			}
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			found++
			if !inDocs(t, text) {
				t.Errorf("%s looks for %q, which the docs no longer say", name, text)
			}
			return true
		})
	}
	if found == 0 {
		t.Error("found nothing that the tests look for in the docs")
	}
}

// example returns the one code block in the file that has this part.
func example(t *testing.T, file, part string) string {
	t.Helper()
	blocks := slices.DeleteFunc(codeBlocks(t, file), func(b string) bool { return !strings.Contains(b, part) })
	if len(blocks) != 1 {
		t.Fatalf("%s has %d examples with %q, want 1", file, len(blocks), part)
	}
	return blocks[0]
}

// address is the one of this machine that newDevice's device sees, which the docs say to fill in.
const address = "198.51.100.1"

// fill puts in what the reader has to, and the image to test. Port 22 may be in use here, so it becomes 2222.
func fill(t *testing.T, example string) string {
	t.Helper()
	const image = "ghcr.io/busybody-dev/agent:latest"
	filled := strings.NewReplacer("<your token>", token, "<the address of this machine>", address, "<its address>", address,
		"22:22", "2222:22", "-p 22 ", "-p 2222 ", "ssh test@", "ssh -p 2222 test@", image, os.Getenv("IMAGE")).Replace(example)
	if left := regexp.MustCompile(`<[a-z ]+>`).FindString(filled); left != "" {
		t.Fatalf("the test doesn't know what to put in place of %s", left)
	}
	return filled
}

// docsSay checks that a command which the test uses is in the docs, and returns it.
func docsSay(t *testing.T, command string) string {
	t.Helper()
	if !inDocs(t, command) {
		t.Fatalf("the docs no longer say %q", command)
	}
	return command
}

func inDocs(t *testing.T, text string) bool {
	t.Helper()
	for file := range examples {
		if strings.Contains(read(t, file), text) {
			return true
		}
	}
	return false
}

// shell runs a script in a folder, and returns what it printed.
func shell(t *testing.T, dir, script string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-euc", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func mustShell(t *testing.T, dir, script string) string {
	t.Helper()
	out, err := shell(t, dir, script)
	if err != nil {
		t.Fatalf("%v\n%s\nprinted:\n%s", err, script, out)
	}
	return out
}

func write(t *testing.T, dir, file, content string) {
	t.Helper()
	// The agent isn't root in its container, so everyone must be able to read the file.
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// gatewayOf returns the IPv4 address of this machine in a Docker network.
func gatewayOf(t *testing.T, network string) string {
	t.Helper()
	for _, ip := range strings.Fields(docker(t, "network", "inspect", network, "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}")) {
		if net.ParseIP(ip).To4() != nil {
			return ip
		}
	}
	t.Fatalf("the network %s has no gateway", network)
	return ""
}

// toHub are the options that make an example use the test's hub instead of the real one.
func toHub(h *hub) string {
	return "--volume " + h.cert + ":/hub.crt:ro --env SSL_CERT_FILE=/hub.crt --env BUSYBODY_HUB=" + h.url + " "
}

var sshAndPostgres = []decoy{{"ssh", 22, "listening", ""}, {"tcp", 5432, "listening", ""}}

// checkReport checks the agent's first heartbeat.
func checkReport(t *testing.T, h *hub, agent string, packetMode bool, decoys []decoy) event {
	t.Helper()
	waitFor(t, "the first heartbeat", func() bool { return len(h.from(agent, "heartbeat")) > 0 })
	b := h.from(agent, "heartbeat")[0]
	if *b.PacketMode != packetMode || !slices.Equal(b.Decoys, decoys) || len(b.Warnings) != 0 {
		t.Errorf("wrong heartbeat: %+v", b)
	}
	return b
}

func waitForHit(t *testing.T, h *hub, agent string, port int) {
	t.Helper()
	waitFor(t, "the hit", func() bool {
		return slices.ContainsFunc(h.from(agent, "hit"), func(e event) bool { return e.Via == "listener" && e.Dest.Port == port })
	})
}

// published is where an example publishes its ssh decoy.
const published = "127.0.0.1:2222"

// touch connects to an ssh decoy.
func touch(t *testing.T, decoy string) {
	t.Helper()
	conn, err := net.Dial("tcp", decoy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	banner := make([]byte, 4)
	if _, err := io.ReadFull(conn, banner); err != nil || string(banner) != "SSH-" {
		t.Errorf("the decoy answered %q, %v", banner, err)
	}
}

func TestDocsDocker(t *testing.T) {
	h := newHub(t, gatewayOf(t, "bridge"))
	image := os.Getenv("IMAGE")
	t.Cleanup(func() { docker(t, "rm", "--force", "fake-db-01") })
	withUDP := docsSay(t, "--publish 161:161/udp") + " --env BUSYBODY_DECOYS=ssh:22,tcp:5432,udp:161 "
	run := fill(t, example(t, "docs/install.md", runDocker))
	if other := docsSay(t, "--publish 2222:22"); !strings.Contains(run, other) {
		t.Fatalf("this doesn't test %s:\n%s", other, run)
	}
	mustShell(t, "", strings.Replace(run, image, toHub(h)+withUDP+image, 1))
	if b := checkReport(t, h, "fake-db-01", true, append(slices.Clone(sshAndPostgres), decoy{"udp", 161, "listening", ""})); b.Address != address {
		t.Errorf("address = %s", b.Address)
	}
	checkFromDevice(t, h)
	command, _, _ := strings.Cut(example(t, "docs/install.md", logs), "\n")
	if out := mustShell(t, "", command); !strings.Contains(out, "Packet mode is on.") {
		t.Errorf("%s:\n%s", command, out)
	}
	mustShell(t, "", docsSay(t, "docker rm --force fake-db-01"))
}

// newDevice adds another device to a network that this machine is in, and returns what to put before a command to run
// it there.
func newDevice(t *testing.T) string {
	t.Helper()
	const name = "busybody-e2e"
	t.Cleanup(func() { mustShell(t, "", "sudo ip netns del "+name) })
	mustShell(t, "", "sudo ip netns add "+name+" && sudo ip link add "+name+" type veth peer name eth0 netns "+name+
		" && sudo ip addr add "+address+"/24 dev "+name+" && sudo ip link set "+name+" up"+
		" && sudo ip -n "+name+" addr add "+device+"/24 dev eth0 && sudo ip -n "+name+" link set eth0 up")
	return "sudo ip netns exec " + name + " "
}

const device = "198.51.100.2"

// hits returns the hits of one mode, after waiting for the first from this address.
func hits(t *testing.T, h *hub, via, from string) []event {
	t.Helper()
	of := func() []event {
		return slices.DeleteFunc(h.from("fake-db-01", "hit"), func(e event) bool { return e.Via != via })
	}
	waitFor(t, "a "+via+" hit from "+from, func() bool {
		return slices.ContainsFunc(of(), func(e event) bool { return e.Source.IP == from })
	})
	return of()
}

// checkFromDevice tries the agent as "Check that it works" says to, from another device and from this machine.
func checkFromDevice(t *testing.T, h *hub) {
	t.Helper()
	onDevice := newDevice(t)

	docsSay(t, "a login through `localhost` shows\nDocker's internal address as the source")
	touch(t, published)
	hits(t, h, "listener", gatewayOf(t, "bridge"))

	docsSay(t, "A scan of `localhost` never reaches the agent")
	h.forget()
	docsSay(t, "It doesn't see FIN, NULL and Xmas scans at all,\nbecause Docker doesn't pass them on.")
	scan := fill(t, example(t, "docs/install.md", nmap))
	// These scans are first. Hits arrive in order, so if they caused one, that's here before the last one's.
	for _, kind := range []string{"-sF", "-sN", "-sX"} {
		mustShell(t, "", onDevice+strings.Replace(scan, "-sS", "-n "+kind, 1)) // -n doesn't wait for DNS.
	}
	for _, command := range []string{strings.Replace(scan, address, "127.0.0.1", 1), onDevice + scan} {
		if out := mustShell(t, "", command); !strings.Contains(out, "2222/tcp open") {
			t.Errorf("%s:\n%s", command, out)
		}
	}
	for _, e := range hits(t, h, "packet", device) {
		if e.Source.IP != device || e.Dest.Port != 22 || e.Detail["flags"] != nil {
			t.Errorf("a scan hit that isn't a SYN from the device: %+v", e)
		}
	}

	// ssh asks this program for the answers that a person would type.
	dir := t.TempDir()
	write(t, dir, "answer", "#!/bin/sh\ncase \"$1\" in *continue*) echo yes ;; *) echo made-up ;; esac\n")
	mustShell(t, dir, "chmod +x answer && ssh-keygen -q -t ed25519 -N '' -f key")
	docsSay(t, "`ssh` offers your public keys first, and asks for a password only once they're refused.")
	for options, want := range map[string][]string{
		"-i " + dir + "/key":         {"publickey", "password"},
		"-o PubkeyAuthentication=no": {"password"}, // Like someone without keys.
	} {
		h.forget()
		command := onDevice + "env SSH_ASKPASS=" + dir + "/answer SSH_ASKPASS_REQUIRE=force " + strings.Replace(fill(t, example(t, "docs/install.md", login)),
			"ssh ", "ssh "+options+" -o UserKnownHostsFile="+dir+"/hosts ", 1)
		if out, err := shell(t, dir, command); err == nil || !strings.Contains(out, "Permission denied") {
			t.Errorf("%s: %v\n%s", command, err, out)
		}
		waitFor(t, fmt.Sprintf("hits for %q", want), func() bool {
			var methods []string
			for _, e := range hits(t, h, "listener", device) {
				login, _ := e.Detail["login"].(map[string]any)
				method, _ := login["method"].(string)
				methods = append(methods, method)
			}
			return slices.Equal(slices.Compact(methods), want)
		})
	}

	h.forget()
	mustShell(t, "", onDevice+"bash -c 'echo public > /dev/udp/"+address+"/161'")
	waitForHit(t, h, "fake-db-01", 161)
}

// TestDocsReleased runs the commands that only work on what's released, so it runs after a release.
func TestDocsReleased(t *testing.T) {
	command := example(t, "README.md", verify)
	mustShell(t, "", command)
	docsSay(t, "`cosign verify-attestation` with `--type spdxjson` and the same options shows those.")
	if out := mustShell(t, "", strings.Replace(command, verify, "cosign verify-attestation --type spdxjson ", 1)); !strings.Contains(out, "payload") {
		t.Errorf("there are no SBOMs:\n%s", out)
	}
	mustShell(t, "", docsSay(t, "docker pull ghcr.io/busybody-dev/agent:latest"))

	dir := t.TempDir()
	write(t, dir, "compose.yaml", strings.Replace(example(t, "docs/install.md", compose), "<the address of this machine>", address, 1))
	write(t, dir, ".env", "BUSYBODY_TOKEN="+token+"\n")
	mustShell(t, dir, docsSay(t, "docker compose pull"))
	if out := mustShell(t, dir, docsSay(t, "helm show values oci://ghcr.io/busybody-dev/charts/agent")); !strings.Contains(out, "decoys:") {
		t.Errorf("the chart's values are:\n%s", out)
	}
	docsSay(t, "To choose one, add `--version`.")
	version := os.Getenv("VERSION")
	if out := mustShell(t, "", "helm show chart oci://ghcr.io/busybody-dev/charts/agent --version "+version); !strings.Contains(out, "\nversion: "+version) {
		t.Errorf("version %s of the chart is:\n%s", version, out)
	}
}

func TestDocsConfiguration(t *testing.T) {
	h := newHub(t, gatewayOf(t, "bridge"))
	dir := t.TempDir()
	write(t, dir, "busybody.yaml", example(t, "docs/configuration.md", configFile))
	write(t, dir, "variables", fill(t, example(t, "docs/configuration.md", variables)))
	for name, options := range map[string]string{
		"file":      docsSay(t, "--volume ./busybody.yaml:/etc/busybody/busybody.yaml:ro") + " --env BUSYBODY_TOKEN=" + token,
		"variables": "--env-file variables",
	} {
		t.Run(name, func(t *testing.T) {
			h.forget()
			id := mustShell(t, dir, "docker run --detach --read-only --cap-drop ALL "+options+" "+toHub(h)+os.Getenv("IMAGE"))
			t.Cleanup(func() { docker(t, "rm", "--force", id) })
			b := checkReport(t, h, "fake-db-02", false, append(slices.Clone(sshAndPostgres), decoy{"udp", 161, "listening", ""}, decoy{"http", 8080, "listening", ""}))
			if !slices.Equal(b.Tags, []string{"env=prod", "team=data"}) {
				t.Errorf("tags = %q", b.Tags)
			}
		})
	}
}

// An attack that uses up all the files the agent may open blinds its decoys, unless the limit is as high as the docs say.
func TestDocsOpenFiles(t *testing.T) {
	docsSay(t, "hits still reach the hub during an attack")
	docsSay(t, "If the limit is low, each decoy keeps fewer connections open, and the log")
	docsSay(t, "If the limit is far too low, the log and every heartbeat have a warning.")
	for name, tt := range map[string]struct{ limit, log, warning string }{
		"far too low": {"--ulimit nofile=40", "too few", "The agent can open only 40 files, which is too few."},
		"low":         {"--ulimit nofile=100", "connections=9", ""}, // 64 for the agent and 2 for each decoy. Three share the rest.
		"docs":        {docsSay(t, "--ulimit nofile=65536"), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNetwork(t)
			id := n.agent(t, "files", strings.Fields(tt.limit)...)
			n.heartbeat(t, "files")
			ip := docker(t, "inspect", id, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
			for range 200 { // Fewer than one decoy allows at once.
				conn, err := net.DialTimeout("tcp", ip+":5432", 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
			}
			// The connections stay open, so this fails if they leave the agent no way to reach the hub.
			waitFor(t, "a hit for every connection", func() bool { return len(n.hub.from("files", "hit")) >= 200 })
			touch(t, ip+":22")
			waitForHit(t, n.hub, "files", 22)
			if log := docker(t, "logs", id); !strings.Contains(log, tt.log) || strings.Contains(log, "too many open files") {
				t.Errorf("want %q in the log:\n%s", tt.log, log)
			}
			if warnings := strings.Join(n.hub.from("files", "heartbeat")[0].Warnings, "\n"); !strings.Contains(warnings, tt.warning) ||
				(warnings == "") != (tt.warning == "") {
				t.Errorf("warnings = %q, want %q", warnings, tt.warning)
			}
		})
	}
}

// An agent that shares a network with the machine sees everyone who connects to it, but not its own connection to the
// hub. Docker changes the source of that one here, because the hub is at an address in a Docker network.
func TestDocsSharedNetwork(t *testing.T) {
	docsSay(t, "Packet mode reports every new TCP connection to the machine, not only those to decoys.")
	docsSay(t, "It ignores what the machine sends to itself")
	h := newHub(t, gatewayOf(t, "bridge"))
	start(t, strings.Fields("--network host --cap-drop ALL --cap-add NET_RAW "+toHub(h)+"--env BUSYBODY_TOKEN="+token+
		" --env BUSYBODY_NAME=fake-db-01 --env BUSYBODY_DECOYS=tcp:5432 "+os.Getenv("IMAGE"))...)
	checkReport(t, h, "fake-db-01", true, []decoy{{"tcp", 5432, "listening", ""}})
	mustShell(t, "", newDevice(t)+"nmap -Pn -sS -p 8080 "+address)
	scanned := false
	for _, e := range hits(t, h, "packet", device) {
		scanned = scanned || e.Source.IP == device && e.Dest.Port == 8080
		if strings.HasSuffix(h.url, ":"+strconv.Itoa(e.Dest.Port)) {
			t.Errorf("the agent reported its own connection to the hub: %+v", e)
		}
	}
	if !scanned {
		t.Error("it didn't report the scan of a port without a decoy")
	}
}

func TestDocsHostNetwork(t *testing.T) {
	h := newHub(t, gatewayOf(t, "bridge"))
	image := os.Getenv("IMAGE")
	run := regexp.MustCompile(`(?m)^  --publish .*\n`).ReplaceAllString(fill(t, example(t, "docs/install.md", runDocker)), "")
	// Port 22 may be in use here, so this is another one below 1024.
	run = strings.Replace(run, image, toHub(h)+"--env BUSYBODY_DECOYS=ssh:1022,tcp:5432 "+docsSay(t, "--network host")+" "+image, 1)
	docsSay(t, "Decoys on ports below 1024 then need `--user 0 --cap-add NET_BIND_SERVICE`.")
	for options, ssh := range map[string]decoy{
		"":                                     {"ssh", 1022, "failed", "permission denied"},
		"--user 0 --cap-add NET_BIND_SERVICE ": {"ssh", 1022, "listening", ""},
	} {
		h.forget()
		mustShell(t, "", strings.Replace(run, image, options+image, 1))
		checkReport(t, h, "fake-db-01", true, []decoy{ssh, {"tcp", 5432, "listening", ""}})
		docker(t, "rm", "--force", "fake-db-01")
	}
}

// The agent must work with what "Sizing" says is enough.
func TestDocsSizing(t *testing.T) {
	n := newNetwork(t)
	limits := docsSay(t, "--cpus 0.1") + " " + docsSay(t, "--memory 256m")
	id := n.agent(t, "sizing", strings.Fields(limits)...)
	n.heartbeat(t, "sizing")

	docsSay(t, "about 10 MiB until something touches a decoy")
	used := docker(t, "stats", "--no-stream", "--format", "{{.MemUsage}}", id)
	var mib float64
	if _, err := fmt.Sscanf(used, "%fMiB / 256MiB", &mib); err != nil || mib > 20 {
		t.Errorf("it uses %s of memory (%v), want about 10MiB", used, err)
	}
	docsSay(t, "only the image, which is less than 20 MB")
	if size, err := strconv.Atoi(docker(t, "image", "inspect", "--format", "{{.Size}}", os.Getenv("IMAGE"))); err != nil || size >= 20_000_000 {
		t.Errorf("the image has %d bytes (%v), want less than 20 MB", size, err)
	}
	docsSay(t, "The agent never writes to disk") // It can't: these tests run it with a read-only one.

	ip := docker(t, "inspect", id, "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
	const many = 200
	var all sync.WaitGroup
	for range many {
		all.Go(func() {
			conn, err := net.Dial("tcp", net.JoinHostPort(ip, "5432"))
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = conn.Close() }()
			if _, err := conn.Write(make([]byte, 64<<10)); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	waitFor(t, "every hit", func() bool { return len(n.hub.from("sizing", "hit")) >= many })
	if state := docker(t, "inspect", id, "--format", "{{.State.Status}} {{.RestartCount}}"); state != "running 0" {
		t.Errorf("the agent is %s after %d connections", state, many)
	}
}

// With an address of its own, the container can't reach this machine, so there's no hub here.
func TestDocsMacvlan(t *testing.T) {
	const card = "busybody-e2e"
	mustShell(t, "", "sudo ip link add "+card+" type dummy && sudo ip link set "+card+" up")
	t.Cleanup(func() { mustShell(t, "", "sudo ip link del "+card) })
	t.Cleanup(func() { mustShell(t, "", "docker rm --force fake-db-01; docker network rm decoys") })
	mustShell(t, "", strings.Replace(example(t, "docs/install.md", macvlan), "parent=eth0", "parent="+card, 1))

	docsSay(t, "replace\n`--publish` and `BUSYBODY_ADDRESS` in the command above with `--network decoys --ip 192.0.2.50`")
	run := regexp.MustCompile(`(?m)^  --(publish|env BUSYBODY_ADDRESS=).*\n`).ReplaceAllString(fill(t, example(t, "docs/install.md", runDocker)), "")
	image := os.Getenv("IMAGE")
	mustShell(t, "", strings.Replace(run, image, "--network decoys --ip 192.0.2.50 --env BUSYBODY_HUB=https://192.0.2.1:1 "+image, 1))
	waitFor(t, "the agent", func() bool { return strings.Contains(docker(t, "logs", "fake-db-01"), "Packet mode is on.") })
	docker(t, append([]string{"run", "--rm"}, helper(t, "ssh", "192.0.2.50", "decoys")...)...)
}

func TestDocsCompose(t *testing.T) {
	h := newHub(t, gatewayOf(t, "bridge"))
	dir := t.TempDir()
	write(t, dir, "compose.yaml", fill(t, example(t, "docs/install.md", compose)))
	if out, err := shell(t, dir, "docker compose config"); err == nil || !strings.Contains(out, "put it in .env") {
		t.Errorf("without a token: %v\n%s", err, out)
	}
	write(t, dir, ".env", "BUSYBODY_TOKEN="+token+"\n")
	// Compose adds this file to the first by itself.
	write(t, dir, "compose.override.yaml", "services:\n  fake-db-01:\n    network_mode: bridge\n    volumes: ['"+h.cert+":/hub.crt:ro']\n"+
		"    environment: {SSL_CERT_FILE: /hub.crt, BUSYBODY_HUB: '"+h.url+"'}\n")
	t.Cleanup(func() { mustShell(t, dir, "docker compose down") })
	mustShell(t, dir, docsSay(t, "docker compose up --detach"))
	if b := checkReport(t, h, "fake-db-01", true, sshAndPostgres); b.Address != address {
		t.Errorf("address = %s", b.Address)
	}
	touch(t, published)
	waitForHit(t, h, "fake-db-01", 22)
}

// kustomization changes the example to use the test's hub, in the folder where the example is.
const kustomization = `resources: [fake-db-01.yaml]
configMapGenerator:
  - name: hub
    files: [hub.crt]
patches:
  - target: {kind: Deployment}
    patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata: {name: fake-db-01}
      spec:
        template:
          spec:
            volumes: [{name: hub, configMap: {name: hub}}]
            containers:
              - name: agent
                volumeMounts: [{name: hub, mountPath: /hub}]
                env:
                  - {name: SSL_CERT_FILE, value: /hub/hub.crt}
                  - {name: BUSYBODY_HUB, value: "THE-HUB"}
`

const (
	cluster = "busybody-e2e"
	rollout = "kubectl rollout status deployment/fake-db-01 --timeout 90s"
)

func TestDocsKubernetes(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "config"))
	t.Cleanup(func() { mustShell(t, "", "kind delete cluster --name "+cluster) })
	mustShell(t, "", "kind create cluster --wait 2m --name "+cluster)
	// The chart installs the released image, which isn't there yet.
	released := "ghcr.io/busybody-dev/agent:" + os.Getenv("VERSION")
	docker(t, "tag", os.Getenv("IMAGE"), released)
	mustShell(t, "", "kind load docker-image --name "+cluster+" "+os.Getenv("IMAGE")+" "+released)
	h := newHub(t, gatewayOf(t, "kind"))
	t.Run("manifest", func(t *testing.T) { testManifest(t, h) })
	t.Run("helm", func(t *testing.T) { testHelm(t, h) })
}

// showWhenFailed shows what's in the cluster if the test fails.
func showWhenFailed(t *testing.T) {
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := shell(t, "", "kubectl get pods,events --all-namespaces; kubectl describe pods; kubectl logs deployment/fake-db-01")
			t.Log(out)
		}
	})
}

// touchService connects to a service in the cluster until a decoy answers.
func touchService(t *testing.T, name string, port string) {
	t.Helper()
	ip := mustShell(t, "", "kubectl get service "+name+" --output jsonpath={.spec.clusterIP}")
	waitFor(t, "the service", func() bool {
		_, err := shell(t, "", "docker exec "+cluster+"-control-plane timeout 5 bash -c ': </dev/tcp/"+ip+"/"+port+"'")
		return err == nil
	})
}

func hubCertificate(t *testing.T, h *hub) string {
	t.Helper()
	cert, err := os.ReadFile(h.cert)
	if err != nil {
		t.Fatal(err)
	}
	return string(cert)
}

func testManifest(t *testing.T, h *hub) {
	createSecret := fill(t, example(t, "docs/install.md", secret))
	file := fill(t, example(t, "docs/install.md", manifest))
	folder := func(file string) string {
		dir := t.TempDir()
		write(t, dir, "hub.crt", hubCertificate(t, h))
		write(t, dir, "fake-db-01.yaml", file)
		write(t, dir, "kustomization.yaml", strings.Replace(kustomization, "THE-HUB", h.url, 1))
		return dir
	}
	dir := folder(file)
	apply := docsSay(t, "kubectl apply --filename fake-db-01.yaml")
	showWhenFailed(t)

	mustShell(t, dir, createSecret)
	if out := mustShell(t, dir, apply+" --dry-run=server"); strings.Contains(out, "Warning") {
		t.Errorf("%s:\n%s", apply, out)
	}
	mustShell(t, dir, "kubectl apply --kustomize . && "+rollout)
	checkReport(t, h, "fake-db-01", true, sshAndPostgres)
	mustShell(t, dir, "kubectl exec deployment/fake-db-01 -- busybody-agent healthcheck")
	touchService(t, "fake-db-01", "22")
	waitForHit(t, h, "fake-db-01", 22)
	_, command, _ := strings.Cut(example(t, "docs/install.md", logs), "\n")
	if out := mustShell(t, dir, command); !strings.Contains(out, "Packet mode is on.") {
		t.Errorf("%s:\n%s", command, out)
	}
	mustShell(t, dir, docsSay(t, "kubectl rollout restart deployment/fake-db-01")+" && "+rollout)

	// The strict namespaces refuse NET_RAW, and nothing else in the example.
	docsSay(t, "Remove the `add` line there.")
	without := regexp.MustCompile(`(?m)^ +add: .*\n`).ReplaceAllString(file, "")
	strict := folder(without)
	for _, level := range []string{"baseline", "restricted"} {
		mustShell(t, "", "kubectl create namespace "+level+" && kubectl label namespace "+level+" pod-security.kubernetes.io/enforce="+level)
		if out := mustShell(t, dir, apply+" --dry-run=server --namespace "+level); !strings.Contains(out, `must not include "NET_RAW"`) {
			t.Errorf("the %s namespace accepts NET_RAW:\n%s", level, out)
		}
		if out := mustShell(t, strict, apply+" --dry-run=server --namespace "+level); strings.Contains(out, "Warning") {
			t.Errorf("the %s namespace refuses the example without NET_RAW:\n%s", level, out)
		}
	}
	mustShell(t, strict, "kubectl delete deployment fake-db-01 --cascade=foreground && kubectl config set-context --current --namespace restricted")
	mustShell(t, strict, createSecret)
	h.forget()
	mustShell(t, strict, "kubectl apply --kustomize . && "+rollout)
	checkReport(t, h, "fake-db-01", false, sshAndPostgres)
	mustShell(t, "", "kubectl delete deployment fake-db-01 --cascade=foreground")
}

// testHelm installs the packaged chart, in the way that the docs say.
func testHelm(t *testing.T, h *hub) {
	const (
		chart     = "oci://ghcr.io/busybody-dev/charts/agent"
		namespace = "decoys"
	)
	showWhenFailed(t)
	file, err := filepath.Abs(os.Getenv("CHART"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	values := fill(t, example(t, "docs/install.md", helmValues))
	write(t, dir, "fake-db-01.yaml", values)
	write(t, dir, "hub.crt", hubCertificate(t, h))
	write(t, dir, "hub.yaml", "hub: "+h.url+"\nenv: [{name: SSL_CERT_FILE, value: /hub/hub.crt}]\n"+
		"volumes: [{name: hub, configMap: {name: hub}}]\nvolumeMounts: [{name: hub, mountPath: /hub}]\n")
	install := strings.TrimSpace(example(t, "docs/install.md", helmInstall))
	if !strings.Contains(install, " "+chart+" ") {
		t.Fatalf("the docs don't install %s:\n%s", chart, install)
	}
	mustShell(t, dir, strings.Replace(docsSay(t, "helm show values oci://ghcr.io/busybody-dev/charts/agent"), chart, file, 1))
	install = strings.Replace(install, chart, file, 1) + " --values hub.yaml --wait --timeout 90s"
	use := func(namespace string) {
		h.forget()
		mustShell(t, dir, "kubectl create namespace "+namespace+" --dry-run=client --output yaml | kubectl apply --filename - && "+
			"kubectl config set-context --current --namespace "+namespace+" && kubectl create configmap hub --from-file hub.crt")
	}

	use(namespace)
	// Kubernetes adds variables for this service to the agent's pod, and they start with BUSYBODY_.
	mustShell(t, dir, "kubectl create service clusterip busybody-postgres --tcp 80:80")
	out := mustShell(t, dir, install)
	if strings.Contains(out, "arning") {
		t.Errorf("%s:\n%s", install, out)
	}
	checkReport(t, h, "fake-db-01", true, sshAndPostgres)
	touchService(t, "fake-db-01", "22")
	waitForHit(t, h, "fake-db-01", 22)
	mustShell(t, dir, "kubectl exec deployment/fake-db-01 -- busybody-agent healthcheck")
	readLog := regexp.MustCompile(`kubectl logs .*`).FindString(out)
	if log := mustShell(t, dir, readLog); !strings.Contains(log, "Packet mode is on.") {
		t.Errorf("%q:\n%s", readLog, log)
	}
	_, command, _ := strings.Cut(example(t, "docs/install.md", logs), "\n")
	mustShell(t, dir, strings.TrimSpace(command)+" "+docsSay(t, "--namespace decoys"))

	docsSay(t, "Run the same command again after changing the file.")
	h.forget()
	write(t, dir, "fake-db-01.yaml", values+"  - { type: http, port: 8080 }\nservice: { name: postgres-backup, type: NodePort }\n")
	mustShell(t, dir, install)
	waitFor(t, "the new decoy", func() bool {
		return slices.ContainsFunc(h.from("fake-db-01", "heartbeat"), func(b event) bool { return slices.Contains(b.Decoys, decoy{"http", 8080, "listening", ""}) })
	})
	touchService(t, "postgres-backup", "8080")
	waitForHit(t, h, "fake-db-01", 8080)
	mustShell(t, dir, "helm uninstall fake-db-01 --cascade foreground --wait")
	// Helm 4 can stop waiting while Kubernetes still removes the last of it.
	waitFor(t, "Kubernetes to remove everything after uninstalling", func() bool {
		return !strings.Contains(mustShell(t, dir, "kubectl get deployments,services,secrets --output name"), "fake-db-01")
	})

	docsSay(t, "Set it to the name of a secret that has the token in the key\n  `token`, and leave out `token`.")
	use("strict")
	mustShell(t, dir, "kubectl label namespace strict pod-security.kubernetes.io/enforce=restricted")
	mustShell(t, dir, fill(t, example(t, "docs/install.md", secret)))
	write(t, dir, "fake-db-01.yaml", strings.Replace(values, "token: "+token+"\n", "existingSecret: fake-db-01\nmode: listener\n", 1))
	if out := mustShell(t, dir, strings.Replace(install, "--namespace "+namespace, "--namespace strict", 1)); strings.Contains(out, "arning") {
		t.Errorf("in a restricted namespace:\n%s", out)
	}
	if b := checkReport(t, h, "fake-db-01", false, sshAndPostgres); b.Mode != "listener" {
		t.Errorf("mode = %s", b.Mode)
	}
}
