//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// vm is the address of the VM, in a network that only it and this machine are in. This machine has the usual address.
const vm = "198.51.100.3"

// registry serves an image like ghcr.io does.
type registry struct {
	image string
	asked atomic.Int32 // How often someone asked for the latest image.
	down  atomic.Bool
}

func newRegistry(t *testing.T, ip string) *registry {
	t.Helper()
	dir := t.TempDir()
	mustShell(t, dir, "docker save "+os.Getenv("IMAGE")+" | tar --extract")
	var index struct{ Manifests []struct{ Digest string } }
	unmarshal(t, filepath.Join(dir, "index.json"), &index)
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	r := &registry{image: listener.Addr().String() + "/agent:latest"}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name := path.Base(req.URL.Path)
		if name == "latest" {
			r.asked.Add(1)
			name = index.Manifests[0].Digest
		}
		if r.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if name == "v2" { // Asks only whether this is a registry.
			return
		}
		file := filepath.Join(dir, "blobs", strings.Replace(name, ":", "/", 1))
		w.Header().Set("Content-Type", "application/octet-stream")
		if path.Base(path.Dir(req.URL.Path)) == "manifests" {
			var manifest struct{ MediaType string }
			unmarshal(t, file, &manifest)
			w.Header().Set("Content-Type", manifest.MediaType)
		}
		w.Header().Set("Docker-Content-Digest", name)
		http.ServeFile(w, req, file)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return r
}

func unmarshal(t *testing.T, file string, into any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(data, into)
	}
	if err != nil {
		t.Errorf("%s: %v", file, err)
	}
}

// ignition returns the settings of the example, and what the VM needs to use the test's network, hub and registry.
func ignition(t *testing.T, h *hub, r *registry, fromDocs string) string {
	t.Helper()
	source := func(content string) map[string]any {
		return map[string]any{"source": "data:;base64," + base64.StdEncoding.EncodeToString([]byte(content))}
	}
	cert, err := os.ReadFile(h.cert)
	if err != nil {
		t.Fatal(err)
	}
	var files []map[string]any
	registryAddress, _, _ := strings.Cut(r.image, "/")
	for file, content := range map[string]string{
		"/etc/hub.crt":                         string(cert),
		"/etc/docker/daemon.json":              `{"insecure-registries": ["` + registryAddress + `"]}`,
		"/etc/systemd/network/00-test.network": "[Match]\nName=e*\n[Network]\nAddress=" + vm + "/24\nGateway=" + address + "\n",
	} {
		files = append(files, map[string]any{"path": file, "mode": 0o644, "contents": source(content)})
	}
	config, err := json.Marshal(map[string]any{
		"ignition": map[string]any{"version": "3.3.0", "config": map[string]any{"merge": []any{source(fromDocs)}}},
		"storage":  map[string]any{"files": files},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(config)
}

// TestDocsFlatcar starts a real VM with the example.
func TestDocsFlatcar(t *testing.T) {
	const network = "busybody-vm"
	t.Cleanup(func() { mustShell(t, "", "sudo ip link del "+network) })
	mustShell(t, "", "sudo ip tuntap add "+network+" mode tap && sudo ip addr add "+address+"/24 dev "+network+" && sudo ip link set "+network+" up")
	h := newHub(t, address)
	r := newRegistry(t, address)

	dir := t.TempDir()
	config := strings.ReplaceAll(fill(t, example(t, "docs/install.md", flatcar)), os.Getenv("IMAGE"), r.image)
	const run = "docker run --rm "
	if !strings.Contains(config, run) {
		t.Fatalf("the test doesn't know where to add the options for its hub:\n%s", config)
	}
	write(t, dir, "fake-db-01.bu", strings.Replace(config, run, run+strings.Replace(toHub(h), h.cert, "/etc/hub.crt", 1), 1))
	mustShell(t, dir, example(t, "docs/install.md", butane))
	fromDocs, err := os.ReadFile(filepath.Join(dir, "fake-db-01.ign"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, dir, "test.ign", ignition(t, h, r, string(fromDocs)))

	docsSay(t, "A Flatcar VM also has to run Flatcar itself: 1 core and 1 GB of memory\nare enough for both.")
	// Without KVM, this works too, but it takes minutes.
	t.Cleanup(func() { mustShell(t, dir, "sudo kill $(sudo cat pid)") })
	mustShell(t, dir, "sudo qemu-system-x86_64 -daemonize -pidfile pid -display none -machine accel=kvm:tcg -cpu max -smp 1 -m 1024"+
		" -drive if=virtio,format=qcow2,snapshot=on,file="+os.Getenv("FLATCAR")+" -fw_cfg name=opt/org.flatcar-linux/config,file=test.ign"+
		" -netdev tap,id=net,ifname="+network+",script=no,downscript=no -device virtio-net-pci,netdev=net -device virtio-rng-pci"+
		" -serial file:$PWD/console -monitor unix:$PWD/monitor,server,nowait")
	console := func() string { return mustShell(t, dir, "sudo cat console") }
	started := func() {
		t.Helper()
		for deadline := time.Now().Add(vmTimeout); len(h.from("fake-db-01", "heartbeat")) == 0; time.Sleep(time.Second) {
			if time.Now().After(deadline) {
				t.Fatalf("the VM's agent didn't report within %s:\n%s", vmTimeout, console())
			}
		}
		if b := checkReport(t, h, "fake-db-01", true, sshAndPostgres); b.Address != vm {
			t.Errorf("address = %s", b.Address)
		}
	}
	started()
	docsSay(t, "**To see the log,** open the VM's screen or serial console")
	waitFor(t, "the agent's log on the VM's console", func() bool { return strings.Contains(console(), "Packet mode is on.") })
	docsSay(t, "logging in is turned\n  off, there and over SSH")
	if strings.Contains(console(), "login:") {
		t.Errorf("the VM's console has a login:\n%s", console())
	}

	touch(t, vm+":22")
	waitForHit(t, h, "fake-db-01", 22)
	docsSay(t, "catches every kind of scan, on every port")
	for kind, flags := range map[string]any{"-sS": nil, "-sF": []any{"fin"}, "-sN": []any{}, "-sX": []any{"fin", "psh", "urg"}} {
		h.forget()
		scan := strings.NewReplacer("-sS", "-n "+kind, "-p 22 ", "-p 4444 ", "<its address>", vm).Replace(example(t, "docs/install.md", nmap))
		mustShell(t, "", scan)
		waitFor(t, "the hit of "+scan, func() bool {
			return slices.ContainsFunc(hits(t, h, "packet", address), func(e event) bool {
				return e.Dest.IP == vm && e.Dest.Port == 4444 && reflect.DeepEqual(e.Detail["flags"], flags)
			})
		})
	}

	// A power cut, while the registry has a problem: the agent starts again with the image that it has.
	docsSay(t, "It gets the newest version every time it starts")
	asked := r.asked.Load()
	r.down.Store(true)
	h.forget()
	mustShell(t, dir, `sudo python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("monitor"); s.sendall(b"system_reset\n"); s.recv(100)'`)
	started()
	if r.asked.Load() == asked {
		t.Error("the VM started again without looking for a new version")
	}
}

const vmTimeout = 5 * time.Minute

// This only checks that Flatcar's own tool accepts the address of the file, because there's no such storage here.
func TestDocsFlatcarWithoutToken(t *testing.T) {
	config := fill(t, example(t, "docs/install.md", flatcar))
	lines := "inline: |\n          BUSYBODY_TOKEN=" + token + "\n          BUSYBODY_NAME=fake-db-01\n          BUSYBODY_DECOYS=ssh:22,tcp:5432\n"
	if !strings.Contains(config, lines) {
		t.Fatalf("the test doesn't know what to replace in:\n%s", config)
	}
	docsSay(t, "save the\n  `BUSYBODY_` lines as `agent.env`")
	docsSay(t, "`gs://` and `https://` work too.")
	source := strings.Replace(docsSay(t, "source: s3://<your bucket>/agent.env"), "<your bucket>", "example", 1)
	for _, scheme := range []string{"s3://", "gs://", "https://"} {
		dir := t.TempDir()
		write(t, dir, "fake-db-01.bu", strings.Replace(config, lines, strings.Replace(source, "s3://", scheme, 1)+"\n", 1))
		mustShell(t, dir, example(t, "docs/install.md", butane))
		if converted := mustShell(t, dir, "cat fake-db-01.ign"); !strings.Contains(converted, scheme+"example/agent.env") || strings.Contains(converted, token) {
			t.Errorf("wrong settings for %s:\n%s", scheme, converted)
		}
	}
}
