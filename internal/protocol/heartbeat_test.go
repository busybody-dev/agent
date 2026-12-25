package protocol

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A heartbeat must look exactly like the example in the docs.
func TestHeartbeatMatchesDocs(t *testing.T) {
	doc, err := os.ReadFile("../../docs/protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(doc), "\n## Heartbeats\n")
	_, rest, _ := strings.Cut(section, "```json\n")
	example, _, _ := strings.Cut(rest, "```")
	want := parse(t, example)

	h := NewHeartbeat(time.Date(2026, 11, 25, 2, 1, 12, 999_999, time.FixedZone("", 2*60*60)))
	h.ID = want["id"].(string)
	h.Agent = "fake-printer-2f"
	h.Version = "2026.1124.93045"
	h.UptimeS = 570240
	h.Mode = "auto"
	h.PacketMode = true
	h.Address = "192.0.2.50"
	h.Tags = append(h.Tags, "env=office", "site=tlv")
	h.Decoys = append(h.Decoys,
		DecoyStatus{Type: "udp", Port: 161, Status: Listening},
		DecoyStatus{Type: "tcp", Port: 9100, Status: Failed, Error: "address in use"})
	if got := encode(t, h); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestEmptyHeartbeat(t *testing.T) {
	now := time.Now()
	a, b := NewHeartbeat(now), NewHeartbeat(now)
	if len(a.ID) != 36 || a.ID == b.ID {
		t.Errorf("IDs %q and %q, want two different UUIDs", a.ID, b.ID)
	}
	got := encode(t, a)
	for _, name := range []string{"tags", "decoys", "warnings"} {
		if list, ok := got[name].([]any); !ok || len(list) != 0 {
			t.Errorf("%s = %v, want an empty list", name, got[name])
		}
	}
	if _, ok := got["address"]; ok {
		t.Error("an unknown address is sent")
	}
}
