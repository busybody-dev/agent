package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// DefaultPath is where the agent looks for its config file.
const DefaultPath = "/etc/busybody/busybody.yaml"

// DefaultHub is the Busybody hub, used when no other hub is set.
const DefaultHub = "https://ingest.busybody.dev"

// Mode says how the agent watches for hits.
type Mode string

const (
	// ModeAuto listens on the decoy ports and adds packet mode when raw packets are available.
	ModeAuto Mode = "auto"
	// ModeListener only listens on the decoy ports.
	ModeListener Mode = "listener"
)

// DecoyType is what a decoy pretends to be.
type DecoyType string

// The decoy types the agent supports.
const (
	SSH  DecoyType = "ssh"
	TCP  DecoyType = "tcp"
	UDP  DecoyType = "udp"
	HTTP DecoyType = "http"
)

// Decoy is one port for the agent to open.
type Decoy struct {
	Type DecoyType
	Port uint16
}

// Config is the agent's settings, checked and with defaults filled in.
type Config struct {
	// Token proves to the hub which agent this is.
	Token Secret
	// Hub is the hub's base URL, without a slash at the end.
	Hub string
	// Name is what the hub calls this agent.
	Name string
	// Address is the IP address or domain name where attackers reach the decoys, to show in the hub. It's empty when
	// not set, and then the agent reports its own IP address.
	Address string
	Tags    []string
	Mode    Mode
	Decoys  []Decoy
	// Warnings are problems that don't stop the agent, in plain language.
	Warnings []string
}

// Error lists everything wrong with the settings, so they can all be fixed in one go. It never contains
// the token.
type Error struct {
	Problems []string
	// Notes are fine by themselves, but can be the reason for one of the problems.
	Notes []string
}

func (e *Error) Error() string {
	var text string
	if len(e.Problems) == 1 {
		text = "there is a problem with the settings: " + e.Problems[0]
	} else {
		text = fmt.Sprintf("there are %d problems with the settings:\n  - %s",
			len(e.Problems), strings.Join(e.Problems, "\n  - "))
	}
	for _, note := range e.Notes {
		text += "\nNote: " + note
	}
	return text
}

// Load reads the settings from the file at path and from environ, which holds "NAME=value" strings as
// returned by os.Environ. A variable wins over the same setting in the file. The file is optional.
// hostname supplies the agent's name when none is set. If anything is wrong, the error is an *Error.
func Load(path string, environ []string, hostname func() (string, error)) (Config, error) {
	c := &checker{}
	var s settings

	data, err := os.ReadFile(path)
	missing := errors.Is(err, fs.ErrNotExist)
	switch {
	case err == nil:
		s = c.parseFile(path, data)
	case !missing:
		c.addf(path, "%s", readProblem(err))
	}

	env := envMap(environ)
	s.override(c.parseEnv(env))

	cfg := c.check(s, env, hostname)
	cfg.Warnings = c.warnings
	if len(c.problems) > 0 {
		notes := c.warnings // A typo can be the reason that something else is missing.
		if missing {
			notes = append(notes, "There is no config file at "+path+
				", so only environment variables were used. That's fine if you didn't add one.")
		}
		return Config{}, &Error{Problems: c.problems, Notes: notes}
	}
	return cfg, nil
}

// item is a setting's text and where it was set, for use in messages.
type item struct {
	text  string
	where string
}

// decoyItem is a decoy as written, before it's checked.
type decoyItem struct {
	typ, port item
}

// settings holds what was written, before it's checked. A nil field was not set. Decoys that were set but
// couldn't be read are an empty list, not nil, because that problem is already reported.
type settings struct {
	token, hub, name, address, mode *item
	tags                            []item
	decoys                          []decoyItem
}

// override replaces every setting that is also set in by.
func (s *settings) override(by settings) {
	for _, f := range []struct{ to, from **item }{
		{&s.token, &by.token},
		{&s.hub, &by.hub},
		{&s.name, &by.name},
		{&s.address, &by.address},
		{&s.mode, &by.mode},
	} {
		if *f.from != nil {
			*f.to = *f.from
		}
	}
	if by.tags != nil {
		s.tags = by.tags
	}
	if by.decoys != nil {
		s.decoys = by.decoys
	}
}

// checker collects problems instead of stopping at the first one.
type checker struct {
	problems []string
	warnings []string
}

func (c *checker) addf(where, format string, args ...any) {
	c.problems = append(c.problems, where+": "+fmt.Sprintf(format, args...))
}
