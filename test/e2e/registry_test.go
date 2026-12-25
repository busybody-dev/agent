//go:build e2e

package e2e

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// newRegistry serves the built image as the registry would after its release, on an address of this machine. It has the
// image only by its digest, so nothing that asks for a tag gets it. It returns its URL.
func newRegistry(t *testing.T, ip string) string {
	t.Helper()
	dir := t.TempDir()
	if out, err := exec.Command("tar", "--extract", "--file", os.Getenv("IMAGE_FILE"), "--directory", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, digest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/busybody-dev/agent/"), "/sha256:")
		blob := filepath.Join(dir, "blobs/sha256", filepath.Base(digest))
		if kind == "manifests" {
			var manifest struct{ MediaType string }
			if data, err := os.ReadFile(blob); err == nil && json.Unmarshal(data, &manifest) == nil {
				w.Header().Set("Content-Type", manifest.MediaType)
			}
		} else if kind != "blobs" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, blob)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server.URL
}
