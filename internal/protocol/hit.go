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
	// Detail is what was captured: a Capture, an Attempt, a SYN, a Stealth or an Echo.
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
	Proto Proto      `json:"proto"`
}

// Proto is the kind of traffic a hit came in on.
type Proto string

const (
	TCP  Proto = "tcp"
	UDP  Proto = "udp"
	ICMP Proto = "icmp"
)

// Capture is the detail of a TCP connection, UDP datagram or HTTP request.
type Capture struct {
	BytesIn    int    `json:"bytes_in"`
	Truncated  bool   `json:"truncated"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	Partial    bool   `json:"partial,omitempty"`
	// Bytes holds exactly what was sent, up to MaxCapture. It's hostile, and can hold real passwords.
	Bytes []byte `json:"capture_b64,omitempty"`
	// Login is the login those bytes hold, if the decoy can tell. It's nil if there isn't one.
	Login *Login `json:"login,omitempty"`
}

// Attempt is the detail of a login attempt that is its own hit, separate from the connection it came in on.
type Attempt struct {
	Login Login `json:"login"`
}

// SYN is the detail of a TCP SYN. Its TTL and window size hint at the operating system that sent it.
type SYN struct {
	// BytesIn is always 0, because there is no connection yet.
	BytesIn int    `json:"bytes_in"`
	TTL     uint8  `json:"ttl"`
	Window  uint16 `json:"window"`
}

// Stealth is the detail of a TCP packet that no real connection has, as FIN, NULL and Xmas scans send.
type Stealth struct {
	// Flags are the names of the TCP flags in the packet, such as "fin". A NULL scan has none.
	Flags  []string `json:"flags"`
	TTL    uint8    `json:"ttl"`
	Window uint16   `json:"window"`
}

// Echo is the detail of one or more ICMP echo requests from the same source.
type Echo struct {
	Count int `json:"count"`
	// TTL is the one of the first of them.
	TTL uint8 `json:"ttl"`
}

// Login is what a client tried to log in with. It looks the same for every type of decoy. Everything in it is
// hostile, and it can hold a real password.
type Login struct {
	Method LoginMethod `json:"method"`
	User   []byte      `json:"user_b64"`
	// Password is set for PasswordLogin, even if it's empty.
	Password []byte `json:"password_b64,omitzero"`
	// PublicKey is set for PublicKeyLogin, in SSH wire format.
	PublicKey []byte `json:"public_key_b64,omitzero"`
}

// LoginMethod is how a client tried to log in.
type LoginMethod string

const (
	PasswordLogin  LoginMethod = "password"
	PublicKeyLogin LoginMethod = "publickey"
)

// NewHit starts a hit that happened at the given time. The caller fills in the rest, and Agent is added
// when the hit is sent.
func NewHit(at time.Time) Hit {
	return Hit{ID: uuid.New().String(), Event: "hit", Time: at.UTC().Truncate(time.Millisecond)}
}
