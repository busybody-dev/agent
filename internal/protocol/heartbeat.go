package protocol

import (
	"time"
	"uuid"
)

// Heartbeat says that the agent is alive, and how it's doing.
type Heartbeat struct {
	ID         string    `json:"id"`
	Event      string    `json:"event"`
	Agent      string    `json:"agent"`
	Time       time.Time `json:"ts"`
	Version    string    `json:"version"`
	UptimeS    int64     `json:"uptime_s"`
	Mode       string    `json:"mode"`
	PacketMode bool      `json:"packet_mode"`
	Address    string    `json:"address,omitempty"`
	Tags       []string  `json:"tags"`
	// Decoys holds every configured decoy, working or not.
	Decoys []DecoyStatus `json:"decoys"`
	// DroppedHits is how many hits were lost since the agent started.
	DroppedHits int `json:"dropped_hits"`
	// Warnings are problems that need someone's attention, in plain language.
	Warnings []string `json:"warnings"`
}

// DecoyStatus says whether a decoy works.
type DecoyStatus struct {
	Type   string `json:"type"`
	Port   uint16 `json:"port"`
	Status Status `json:"status"`
	// Error says why a decoy failed.
	Error string `json:"error,omitempty"`
}

// Status is whether a decoy works.
type Status string

const (
	Listening Status = "listening"
	Failed    Status = "failed"
)

// NewHeartbeat starts a heartbeat sent at the given time. Its lists are empty, so append to them: a nil list
// would be sent as null.
func NewHeartbeat(at time.Time) Heartbeat {
	return Heartbeat{
		ID:       uuid.New().String(),
		Event:    "heartbeat",
		Time:     at.UTC().Truncate(time.Millisecond),
		Tags:     []string{},
		Decoys:   []DecoyStatus{},
		Warnings: []string{},
	}
}
