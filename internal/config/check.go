package config

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxName = 253
	maxTag  = 128
)

var (
	reference = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)
	validName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	allDigits = regexp.MustCompile(`^[0-9]+$`)
)

// check turns the settings into a Config. Problems never quote a value, because a mistake can put the token
// in any setting.
func (c *checker) check(s settings, env map[string]string, hostname func() (string, error)) Config {
	c.proxy(env)
	return Config{
		Token:   NewSecret(c.token(s.token, env)),
		Hub:     c.hub(s.hub),
		Name:    c.name(s.name, hostname),
		Address: c.address(s.address),
		Tags:    c.tags(s.tags),
		Mode:    c.mode(s.mode),
		Decoys:  c.decoys(s.decoys),
	}
}

func (c *checker) token(v *item, env map[string]string) string {
	if v == nil {
		c.addf("token", "this is required. Copy it from the hub and set it as %sTOKEN", envPrefix)
		return ""
	}
	token := strings.TrimSpace(v.text)
	if m := reference.FindStringSubmatch(token); m != nil {
		token = strings.TrimSpace(env[m[1]])
		if token == "" {
			c.addf(v.where, "the token comes from an environment variable that isn't set")
			return ""
		}
	}
	if token == "" {
		c.addf(v.where, "the token is empty")
	}
	// The token goes into a request header, so only visible ASCII is safe.
	for _, r := range token {
		if r <= ' ' || r > '~' {
			c.addf(v.where, "the token has a space or another character that can't be in a token. Copy it again")
			break
		}
	}
	return token
}

func (c *checker) hub(v *item) string {
	if v == nil {
		return DefaultHub
	}
	u, err := url.Parse(strings.TrimSpace(v.text))
	switch {
	case err != nil || u.Scheme != "https" || !validHost(u.Hostname()) || !validURLPort(u):
		c.addf(v.where, "hub must be an address that starts with https://, such as %s", DefaultHub)
	case u.User != nil:
		c.addf(v.where, "hub can't contain a username or password. Use the token instead")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		c.addf(v.where, "hub can't contain ? or #")
	default:
		return strings.TrimRight(u.String(), "/")
	}
	return ""
}

func validURLPort(u *url.URL) bool {
	return !strings.HasSuffix(u.Host, ":") && (u.Port() == "" || parsePort(u.Port()) != 0)
}

// proxy checks the standard variables for a proxy. Go reads them itself, but it ignores an address it can't
// read and connects directly, without a word.
func (c *checker) proxy(env map[string]string) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} { // Go uses the first one that's set.
		if value, ok := env[name]; ok {
			if !validProxy(value) {
				c.addf(name, "this must be the address of a proxy, such as http://proxy.example.com:3128. It can "+
					"start with http://, https:// or socks5://. In its password, write # as %%23, ? as %%3F and / as %%2F")
			}
			return
		}
	}
}

func validProxy(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		// Like Go, accept an address without http:// in front.
		if u, err = url.Parse("http://" + s); err != nil {
			return false
		}
	}
	// A # or ? in a password ends the address too early. Part of the password then looks like the name and port of the
	// proxy, and those are logged.
	if strings.ContainsAny(s, "?#") {
		return false
	}
	// The name of a container can have characters that a domain name can't, so any name will do.
	return slices.Contains([]string{"http", "https", "socks5", "socks5h"}, u.Scheme) &&
		u.Hostname() != "" && validURLPort(u) && strings.Trim(u.Path, "/") == ""
}

func (c *checker) name(v *item, hostname func() (string, error)) string {
	if v == nil {
		host, err := hostname()
		if err != nil || !isName(host) {
			c.addf("name", "the machine's hostname can't be used as a name. Set %sNAME", envPrefix)
		}
		return host
	}
	name := strings.TrimSpace(v.text)
	if !isName(name) {
		c.addf(v.where, "name can only have letters, digits, dots, dashes and underscores, must start and end "+
			"with a letter or digit, and can be up to %d characters", maxName)
	}
	return name
}

func isName(s string) bool {
	return len(s) <= maxName && validName.MatchString(s)
}

func (c *checker) address(v *item) string {
	if v == nil {
		return ""
	}
	address := strings.TrimSpace(v.text)
	if !validHost(address) {
		c.addf(v.where, "address must be an IP or FQDN, without a port")
	}
	return address
}

// validHost reports whether s is an IP address or a domain name.
func validHost(s string) bool {
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified()
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	// A last part made of digits means a mistyped IP address, such as 192.0.2.300.
	return len(s) <= 253 && !allDigits.MatchString(labels[len(labels)-1])
}

func (c *checker) tags(items []item) []string {
	var tags []string
	for _, v := range items {
		tag := strings.TrimSpace(v.text)
		switch {
		case tag == "":
			c.addf(v.where, "there is an empty tag")
		case len(tag) > maxTag:
			c.addf(v.where, "a tag can be up to %d bytes long", maxTag)
		case strings.Contains(tag, ",") || strings.ContainsFunc(tag, func(r rune) bool { return !unicode.IsPrint(r) }):
			c.addf(v.where, "a tag can't contain commas or invisible characters")
		default:
			tags = append(tags, tag)
		}
	}
	return tags
}

func (c *checker) mode(v *item) Mode {
	if v == nil {
		return ModeAuto
	}
	mode := Mode(strings.TrimSpace(v.text))
	if mode != ModeAuto && mode != ModeListener {
		c.addf(v.where, "mode must be auto or listener")
	}
	return mode
}

func (c *checker) decoys(items []decoyItem) []Decoy {
	if items == nil {
		c.addf("decoys", "at least one is required. For example, set %sDECOYS to ssh:22,tcp:5432", envPrefix)
	}
	type socket struct {
		udp  bool
		port uint16
	}
	var decoys []Decoy
	taken := map[socket]bool{}
	for _, v := range items {
		typ := DecoyType(strings.TrimSpace(v.typ.text))
		port := parsePort(strings.TrimSpace(v.port.text))
		known := typ == SSH || typ == TCP || typ == UDP || typ == HTTP
		if !known {
			c.addf(v.typ.where, "a decoy's type must be ssh, tcp, udp or http")
		}
		if port == 0 {
			c.addf(v.port.where, "a decoy's port must be a number from 1 to 65535")
		}
		if !known || port == 0 {
			continue
		}
		s := socket{udp: typ == UDP, port: port}
		if taken[s] {
			c.addf(v.port.where, "port %d is used by more than one decoy. Only a udp decoy can share a port with "+
				"another type", port)
			continue
		}
		taken[s] = true
		decoys = append(decoys, Decoy{Type: typ, Port: port})
	}
	return decoys
}

// parsePort returns 0 when s isn't a port number.
func parsePort(s string) uint16 {
	port, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}
