package protocol

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func parse(t *testing.T, data string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(data), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func encode(t *testing.T, v any) map[string]any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, string(data))
}

// A hit must look exactly like the first example in the docs.
func TestHitMatchesDocs(t *testing.T) {
	doc, err := os.ReadFile("../../docs/protocol.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(doc), "```json\n")
	example, _, _ := strings.Cut(rest, "```")
	want := parse(t, example)

	capture, err := base64.StdEncoding.DecodeString(want["detail"].(map[string]any)["capture_b64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	duration := int64(2140)
	hit := NewHit(time.Date(2026, 11, 25, 2, 7, 41, 208_999_999, time.FixedZone("", 2*60*60)))
	hit.ID = want["id"].(string)
	hit.Agent = "fake-db-01"
	hit.Via = Listener
	hit.Decoy = &Decoy{Type: "tcp", Port: 5432}
	hit.Source = Source{IP: netip.MustParseAddr("192.0.2.14"), Port: 51544}
	hit.Dest = Dest{IP: netip.MustParseAddr("192.0.2.40"), Port: 5432, Proto: "tcp"}
	hit.Detail = Capture{BytesIn: 71, DurationMS: &duration, Bytes: capture}

	if got := encode(t, hit); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// Zeros that mean something are sent. Fields that don't apply are left out.
func TestCaptureFields(t *testing.T) {
	zero := int64(0)
	for name, tt := range map[string]struct {
		capture Capture
		want    string
	}{
		"nothing sent": {Capture{DurationMS: &zero}, `{"bytes_in": 0, "truncated": false, "duration_ms": 0}`},
		"partial":      {Capture{Partial: true}, `{"bytes_in": 0, "truncated": false, "partial": true}`},
		"truncated": {Capture{BytesIn: 9, Truncated: true, Bytes: []byte{0, 255}},
			`{"bytes_in": 9, "truncated": true, "capture_b64": "AP8="}`},
	} {
		t.Run(name, func(t *testing.T) {
			if got, want := encode(t, tt.capture), parse(t, tt.want); !reflect.DeepEqual(got, want) {
				t.Errorf("got  %v\nwant %v", got, want)
			}
		})
	}
}

func TestNewHitHasItsOwnID(t *testing.T) {
	now := time.Now()
	a, b := NewHit(now), NewHit(now)
	if len(a.ID) != 36 || a.ID == b.ID {
		t.Errorf("IDs %q and %q, want two different UUIDs", a.ID, b.ID)
	}
	if a.Event != "hit" {
		t.Errorf("event = %q, want hit", a.Event)
	}
}
