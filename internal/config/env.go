package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// envPrefix comes before a setting's name in upper case to make its variable, such as BUSYBODY_TOKEN.
const envPrefix = "BUSYBODY_"

// serviceVar matches the variables Kubernetes adds to every pod for each Service in the namespace. A
// Service called "busybody" creates BUSYBODY_PORT, BUSYBODY_SERVICE_HOST and so on, which aren't settings.
var serviceVar = regexp.MustCompile(`_SERVICE_(HOST|PORT)(_.+)?$|_PORT_\d+_(TCP|UDP|SCTP)(_(PROTO|PORT|ADDR))?$`)

// safeVar matches the names of variables that can be in a message. Any other could be a token in the wrong place.
var safeVar = regexp.MustCompile(`^[A-Z0-9_]+$`)

// envMap turns "NAME=value" strings into a map. An empty variable counts as not set.
func envMap(environ []string) map[string]string {
	env := map[string]string{}
	for _, v := range environ {
		if name, value, _ := strings.Cut(v, "="); strings.TrimSpace(value) != "" {
			env[name] = value
		}
	}
	return env
}

// parseEnv reads the settings from environment variables. One that it doesn't know is only a warning, because others
// can add variables too, such as whoever runs the cluster.
func (c *checker) parseEnv(env map[string]string) settings {
	var s settings
	text := func(to **item) func(item) { return func(v item) { *to = &v } }
	handlers := map[string]func(item){
		"TOKEN":   text(&s.token),
		"HUB":     text(&s.hub),
		"NAME":    text(&s.name),
		"ADDRESS": text(&s.address),
		"MODE":    text(&s.mode),
		"TAGS": func(v item) {
			for i, tag := range strings.Split(v.text, ",") {
				s.tags = append(s.tags, item{text: tag, where: entry(v, i)})
			}
		},
		"DECOYS": func(v item) {
			for i, decoy := range strings.Split(v.text, ",") {
				typ, port, _ := strings.Cut(decoy, ":")
				s.decoys = append(s.decoys, decoyItem{
					typ:  item{text: typ, where: entry(v, i)},
					port: item{text: port, where: entry(v, i)},
				})
			}
		},
	}

	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	var unknown []string
	for _, name := range names {
		setting, ours := strings.CutPrefix(name, envPrefix)
		if !ours || isServiceVar(name, env[name]) {
			continue
		}
		if handle, ok := handlers[setting]; ok {
			handle(item{text: env[name], where: name})
			continue
		}
		if !safeVar.MatchString(name) {
			name = envPrefix + "..."
		}
		unknown = append(unknown, name)
	}
	if unknown != nil {
		c.warnings = append(c.warnings, "These variables start with "+envPrefix+" but aren't settings, so the agent "+
			"ignores them: "+strings.Join(unknown, ", ")+". Check them for typos.")
	}
	return s
}

// entry names one entry of a comma-separated variable, counting from 1.
func entry(v item, i int) string {
	return fmt.Sprintf("%s, entry %d", v.where, i+1)
}

func isServiceVar(name, value string) bool {
	return serviceVar.MatchString(name) || strings.HasSuffix(name, "_PORT") && strings.Contains(value, "://")
}
