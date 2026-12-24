package protocol

import (
	"net/netip"
	"time"
	"uuid"
)

// Via says which detection mode saw a hit.
type Via string

const (
	// Listener is a connection, datagram or request to a decoy port.
	Listener Via = "listener"
	// Packet is a raw packet seen in packet mode.
	Packet Via = "packet"
)

// MaxCapture is how many of the received bytes a hit can hold.
const MaxCapture = 64 << 10

// Hit is one touch of the agent.
type Hit struct {
	ID    string    `json:"id"`
	Event string    `json:"event"`
	Agent string    `json:"agent"`
	Time  time.Time `json:"ts"`
	Via   Via       `json:"via"`
	// Decoy is nil when a scan touches a port that has no decoy.
	Decoy  *Decoy `json:"decoy,omitempty"`
	Source Source `json:"source"`
	Dest   Dest   `json:"dest"`
	// Detail is what was captured, such as a Capture.
	Detail any `json:"detail"`
}

// Decoy is the decoy that was touched.
type Decoy struct {
	Type string `json:"type"`
	Port uint16 `json:"port"`
}

// Source is where a hit came from.
type Source struct {
	IP   netip.Addr `json:"ip"`
	Port uint16     `json:"port,omitempty"`
	// Claimed is true when the address is unproven and could be spoofed.
	Claimed bool `json:"claimed"`
}

// Dest is what was touched, as the agent sees it.
type Dest struct {
	IP    netip.Addr `json:"ip"`
	Port  uint16     `json:"port,omitempty"`
	Proto string     `json:"proto"`
}

// Capture is the detail of a TCP connection, UDP datagram or HTTP request.
type Capture struct {
	BytesIn    int    `json:"bytes_in"`
	Truncated  bool   `json:"truncated"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	Partial    bool   `json:"partial,omitempty"`
	// Bytes holds exactly what was sent, up to MaxCapture. It's hostile, and can hold real passwords.
	Bytes []byte `json:"capture_b64,omitempty"`
}

// NewHit starts a hit that happened at the given time. The caller fills in the rest, and Agent is added
// when the hit is sent.
func NewHit(at time.Time) Hit {
	return Hit{ID: uuid.New().String(), Event: "hit", Time: at.UTC().Truncate(time.Millisecond)}
}
