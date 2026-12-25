//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	token    = "e2e-token"
	badToken = "e2e-token-that-is-rejected"
)

// Everything an event can hold, as docs/protocol.md describes it. This doesn't use the agent's own types,
// because then a mistake in those would go unnoticed.
type event struct {
	ID    string `json:"id"`
	Event string `json:"event"`
	Agent string `json:"agent"`
	TS    string `json:"ts"`

	Via    string `json:"via"`
	Decoy  *decoy `json:"decoy"`
	Source struct {
		IP      string `json:"ip"`
		Port    int    `json:"port"`
		Claimed *bool  `json:"claimed"`
	} `json:"source"`
	Dest struct {
		IP    string `json:"ip"`
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	} `json:"dest"`
	Detail map[string]any `json:"detail"`

	Version     string   `json:"version"`
	UptimeS     *int     `json:"uptime_s"`
	Mode        string   `json:"mode"`
	PacketMode  *bool    `json:"packet_mode"`
	Address     string   `json:"address"`
	Tags        []string `json:"tags"`
	Decoys      []decoy  `json:"decoys"`
	DroppedHits *int     `json:"dropped_hits"`
	Warnings    []string `json:"warnings"`
}

type decoy struct {
	Type   string `json:"type"`
	Port   int    `json:"port"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

// hub is a receiver that checks every request against docs/protocol.md.
type hub struct {
	url  string
	cert string // The file with its certificate.

	certificate tls.Certificate

	mu     sync.Mutex
	events []event
}

// newHub starts a hub on an address of this machine that the containers can reach.
func newHub(t *testing.T, ip string) *hub {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(ip)},
		DNSNames: []string{proxiedHub}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	h := &hub{cert: filepath.Join(t.TempDir(), "hub.crt"), certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
	// The agent isn't root in its container, so everyone must be able to read the file.
	if err := os.WriteFile(h.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.receive(t, w, r) }))
	_ = server.Listener.Close()
	server.Listener = listener
	server.TLS = &tls.Config{Certificates: []tls.Certificate{h.certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)
	h.url = "https://" + listener.Addr().String()
	return h
}

var (
	isUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString
	isUTC  = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$`).MatchString
)

func (h *hub) receive(t *testing.T, w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("reading a request: %v", err)
	}
	if r.Method != http.MethodPost || r.URL.Path != "/v1/events" || r.Header.Get("Content-Type") != "application/json" ||
		r.Header.Get("User-Agent") != "busybody-agent/"+os.Getenv("VERSION") || len(body) > 1<<20 {
		t.Errorf("wrong request: %s %s %v with %d bytes", r.Method, r.URL, r.Header, len(body))
	}
	var events []event
	batch := bytes.HasPrefix(body, []byte("["))
	if !batch {
		body = slices.Concat([]byte("["), body, []byte("]"))
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&events); err != nil {
		t.Errorf("this isn't in the docs: %v in %s", err, body)
	}
	for _, e := range events {
		_, timeErr := time.Parse(time.RFC3339, e.TS)
		if !isUUID(e.ID) || !isUTC(e.TS) || timeErr != nil || e.Agent == "" || e.Event != "hit" && e.Event != "heartbeat" {
			t.Errorf("wrong event: %s", body)
		}
		if batch && e.Event == "heartbeat" {
			t.Errorf("a heartbeat in a batch: %s", body)
		}
	}
	h.mu.Lock()
	h.events = append(h.events, events...)
	h.mu.Unlock()
	switch r.Header.Get("Authorization") {
	case "Bearer " + token:
	case "Bearer " + badToken:
		w.WriteHeader(http.StatusUnauthorized)
	default:
		t.Errorf("wrong token")
	}
}

// address is where the hub listens.
func (h *hub) address() string {
	return strings.TrimPrefix(h.url, "https://")
}

// forget removes everything that arrived until now.
func (h *hub) forget() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = nil
}

// sent returns every hit that the decoy on this port sent, including the partial ones.
func (h *hub) sent(agent string, port int) []event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(h.events), func(e event) bool {
		return e.Agent != agent || e.Event != "hit" || e.Via != "listener" || e.Dest.Port != port
	})
}

// from returns the events of one kind from one agent. Of a hit that was sent twice, partial and then complete,
// it returns the last.
func (h *hub) from(agent, kind string) []event {
	h.mu.Lock()
	defer h.mu.Unlock()
	var found []event
	for _, e := range h.events {
		if e.Agent != agent || e.Event != kind {
			continue
		}
		if i := slices.IndexFunc(found, func(f event) bool { return f.ID == e.ID }); i >= 0 {
			found[i] = e
		} else {
			found = append(found, e)
		}
	}
	return found
}
