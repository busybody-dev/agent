package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const secret = "bb_agt_7Kq2xV9mN4pLr8Tz"

func host() (string, error) { return "db-host-3", nil }

// write puts a config file in a new folder and returns its path.
func write(t testing.TB, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "busybody.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// problems loads settings that must be wrong and returns what's wrong with them, without the file's path.
func problems(t *testing.T, path string, environ ...string) []string {
	t.Helper()
	cfg, err := Load(path, environ, host)
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("Load() = %+v, %v; want an *Error", cfg, err)
	}
	if !reflect.DeepEqual(cfg, Config{}) {
		t.Errorf("Load() returned settings along with an error: %+v", cfg)
	}
	var found []string
	for _, p := range e.Problems {
		found = append(found, strings.ReplaceAll(p, path, "FILE"))
	}
	return found
}

// wantProblems checks for exactly these problems, in order. Each want is a part of the message.
func wantProblems(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d problems, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("problem %d = %q, want it to contain %q", i+1, got[i], want[i])
		}
	}
}

func TestLoad(t *testing.T) {
	const minimal = "token: " + secret + "\ndecoys: [{ type: ssh, port: 22 }]\n"
	defaults := Config{Token: NewSecret(secret), Hub: DefaultHub, Name: "db-host-3", Mode: ModeAuto,
		Decoys: []Decoy{{SSH, 22}}}
	full := Config{Token: NewSecret(secret), Hub: "https://hub.example.com/in", Name: "fake-db-02", Address: "192.0.2.40",
		Tags: []string{"env=prod", "team=data"}, Mode: ModeListener,
		Decoys: []Decoy{{SSH, 22}, {TCP, 5432}, {UDP, 161}, {HTTP, 8080}}}

	with := func(change func(*Config)) Config {
		c := defaults
		change(&c)
		return c
	}
	for name, tt := range map[string]struct {
		file    string
		environ []string
		want    Config
	}{
		"file with only what's required": {file: minimal, want: defaults},
		"file with everything": {
			file: `
hub: https://hub.example.com/in/
token: ` + secret + `
name: fake-db-02
address: 192.0.2.40
tags: [env=prod, team=data]
mode: listener
decoys:
  - { type: ssh,  port: 22 }
  - { type: tcp,  port: 5432 }
  - type: udp
    port: 161
  - { port: "8080", type: http }
`,
			want: full,
		},
		"variables with everything": {
			environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_HUB=https://hub.example.com/in",
				"BUSYBODY_NAME=fake-db-02", "BUSYBODY_ADDRESS=192.0.2.40", "BUSYBODY_TAGS=env=prod, team=data",
				"BUSYBODY_MODE=listener", "BUSYBODY_DECOYS=ssh:22, tcp:5432,udp: 161 ,http:8080"},
			want: full,
		},
		"variables win over the file, one setting at a time": {
			file: "name: from-file\nmode: listener\ntags: [a, b]\n" + minimal,
			environ: []string{"BUSYBODY_NAME=from-env", "BUSYBODY_TAGS=c",
				"BUSYBODY_DECOYS=udp:53"},
			want: with(func(c *Config) {
				c.Name, c.Mode, c.Tags, c.Decoys = "from-env", ModeListener, []string{"c"}, []Decoy{{UDP, 53}}
			}),
		},
		"a variable replaces a wrong value in the file": {
			file: "mode: nonsense\n" + minimal, environ: []string{"BUSYBODY_MODE=auto"}, want: defaults,
		},
		"empty variables count as not set": {
			file: minimal, environ: []string{"BUSYBODY_NAME=", "BUSYBODY_MODE=  ", "BUSYBODY_DECOYS=", "BUSYBODY_TYPO="},
			want: defaults,
		},
		"blank settings in the file count as not set": {
			file: minimal + "hub:\nname: ~\naddress: null\ntags:\nmode:\n", want: defaults,
		},
		"empty file": {
			file: "", environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=ssh:22"}, want: defaults,
		},
		"file with only comments": {
			file: "# nothing yet\n", environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=ssh:22"},
			want: defaults,
		},
		"file with only null": {
			file: "~\n", environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=ssh:22"}, want: defaults,
		},
		"unrelated and Kubernetes variables are ignored": {
			file: minimal,
			environ: []string{"PATH=/bin", "NAME=other", "busybody_name=other", "NOVALUE",
				"BUSYBODY_PORT=tcp://192.0.2.1:80", "BUSYBODY_SERVICE_HOST=192.0.2.1", "BUSYBODY_SERVICE_PORT=80",
				"BUSYBODY_SERVICE_PORT_HTTP=80", "BUSYBODY_PORT_80_TCP=tcp://192.0.2.1:80",
				"BUSYBODY_PORT_80_TCP_ADDR=192.0.2.1", "BUSYBODY_AGENT_PORT_53_UDP_PROTO=udp"},
			want: defaults,
		},
		"unknown variables are only a warning, in a fixed order": {
			file: minimal, environ: []string{"BUSYBODY_Z=1", "BUSYBODY_PORT=22", "BUSYBODY_DECOY=" + secret, "BUSYBODY_=1", "BUSYBODY_" + secret + "=1"},
			want: with(func(c *Config) {
				c.Warnings = []string{"These variables start with BUSYBODY_ but aren't settings, so the agent ignores them: " +
					"BUSYBODY_, BUSYBODY_DECOY, BUSYBODY_PORT, BUSYBODY_Z, BUSYBODY_.... Check them for typos."}
			}),
		},
		"token from a variable named in the file": {
			file:    "token: ${MY_TOKEN}\ndecoys: [{ type: ssh, port: 22 }]\n",
			environ: []string{"MY_TOKEN=" + secret + "\n"}, want: defaults,
		},
		"spaces around the token are dropped": {
			environ: []string{"BUSYBODY_TOKEN= " + secret + "\n", "BUSYBODY_DECOYS=ssh:22"}, want: defaults,
		},
		"values that look like other YAML types stay as written": {
			file: minimal + "name: 007\ntags: [no, 1.0, yes]\n",
			want: with(func(c *Config) { c.Name, c.Tags = "007", []string{"no", "1.0", "yes"} }),
		},
		"udp can share a port with another type": {
			environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=tcp:53,udp:53"},
			want:    with(func(c *Config) { c.Decoys = []Decoy{{TCP, 53}, {UDP, 53}} }),
		},
		"lowest and highest port": {
			environ: []string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=tcp:1,tcp:65535"},
			want:    with(func(c *Config) { c.Decoys = []Decoy{{TCP, 1}, {TCP, 65535}} }),
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Load(write(t, tt.file), tt.environ, host)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}

	t.Run("no file", func(t *testing.T) {
		got, err := Load(filepath.Join(t.TempDir(), "none.yaml"),
			[]string{"BUSYBODY_TOKEN=" + secret, "BUSYBODY_DECOYS=ssh:22"}, host)
		if err != nil || !reflect.DeepEqual(got, defaults) {
			t.Errorf("got %+v, %v; want %+v", got, err, defaults)
		}
	})
}

func TestLoadFileProblems(t *testing.T) {
	const ok = "token: " + secret + "\ndecoys: [{ type: ssh, port: 22 }]\n" // Two lines.
	for name, tt := range map[string]struct {
		file string
		want []string
	}{
		"everything wrong at once": {
			file: "token: a b\nhub: http://hub.example.com\nname: -x\naddress: 192.0.2.300\ntags: ['']\nmode: on\n" +
				"decoys: [{ type: ftp, port: 0 }]\n",
			want: []string{"FILE, line 1: the token has a space", "FILE, line 2: hub must", "FILE, line 3: name can",
				"FILE, line 4: address must", "FILE, line 5: there is an empty tag", "FILE, line 6: mode must",
				"FILE, line 7: a decoy's type must", "FILE, line 7: a decoy's port must"},
		},
		"nothing set": {file: "", want: []string{"token: this is required", "decoys: at least one is required"}},
		"broken YAML": {file: ok + "name: [\n",
			want: []string{"FILE, near line 3: this isn't valid YAML", "token: this is required", "decoys: at least one"}},
		"broken YAML without a line number": {file: "\xff\xfe\x00",
			want: []string{"FILE: this isn't valid YAML", "token: this is required", "decoys: at least one"}},
		"two documents": {file: ok + "---\nname: x\n",
			want: []string{"FILE: this file has more than one YAML document", "token: this is required", "decoys: at least one"}},
		"broken second document": {file: ok + "---\nname: [\n",
			want: []string{"FILE, near line 4: this isn't valid YAML", "token: this is required", "decoys: at least one"}},
		"not a list of settings": {file: "token " + secret + "\n",
			want: []string{"FILE, line 1: the file must be a list of settings", "token: this", "decoys: at least"}},
		"unknown setting":       {file: ok + "decoy: x\n", want: []string{`FILE, line 3: there is no setting called "decoy" here`}},
		"unknown risky setting": {file: ok + secret + ": x\n", want: []string{"FILE, line 3: there is no such setting here"}},
		"setting repeated":      {file: ok + "mode: auto\nmode: listener\n", want: []string{"FILE, line 4: mode is set more than once"}},
		"value is a list":       {file: ok + "name: [a]\n", want: []string{"FILE, line 3: name must be a single value"}},
		"value is an alias":     {file: ok + "name: &a x\naddress: *a\n", want: []string{"FILE, line 4: address must be a single value"}},
		"tags is one value":     {file: ok + "tags: env=prod\n", want: []string{"FILE, line 3: tags must be a list"}},
		"tag is a mapping":      {file: ok + "tags: [{ env: prod }]\n", want: []string{"FILE, line 3: each tag must be a single value"}},
		"tag with a comma":      {file: ok + "tags: ['a,b']\n", want: []string{"FILE, line 3: a tag can't contain commas"}},
		"tag with a line break": {file: ok + "tags: [\"a\\nb\"]\n", want: []string{"FILE, line 3: a tag can't contain commas"}},
		"token is quoted empty": {file: "token: ''\ndecoys: [{ type: ssh, port: 22 }]\n", want: []string{"FILE, line 1: the token is empty"}},
		"token variable not set": {file: "token: ${NOPE}\ndecoys: [{ type: ssh, port: 22 }]\n",
			want: []string{"FILE, line 1: the token comes from an environment variable that isn't set"}},
		"decoys is one value": {file: "token: x\ndecoys: ssh\n", want: []string{"FILE, line 2: decoys must be a list"}},
		"decoys is empty":     {file: "token: x\ndecoys: []\n", want: []string{"decoys: at least one is required"}},
		"decoy is one value":  {file: "token: x\ndecoys: [ssh]\n", want: []string{"FILE, line 2: each decoy must have a type and a port"}},
		"decoy has an unknown setting": {file: "token: x\ndecoys:\n  - { type: ssh, prot: 22 }\n",
			want: []string{`FILE, line 3: there is no setting called "prot" here. Use type and port`}},
		"decoy without a port": {file: "token: x\ndecoys:\n  - type: ssh\n", want: []string{"FILE, line 3: a decoy's port must"}},
		"decoy with a blank type": {file: "token: x\ndecoys:\n  - type:\n    port: 22\n",
			want: []string{"FILE, line 3: a decoy's type must"}},
		"one good and one bad decoy": {file: "token: x\ndecoys:\n  - { type: ssh, port: 22 }\n  - { type: ssh, port: [1] }\n",
			want: []string{"FILE, line 4: port must be a single value"}},
		"two decoys on one port": {file: "token: x\ndecoys:\n  - { type: ssh, port: 22 }\n  - { type: http, port: 22 }\n",
			want: []string{"FILE, line 4: port 22 is used by more than one decoy"}},
	} {
		t.Run(name, func(t *testing.T) {
			wantProblems(t, problems(t, write(t, tt.file)), tt.want...)
		})
	}
}

func TestLoadVariableProblems(t *testing.T) {
	path := write(t, "")
	for name, tt := range map[string]struct {
		environ []string
		want    []string
	}{
		"empty tag": {environ: []string{"BUSYBODY_TAGS=a,,b"}, want: []string{"BUSYBODY_TAGS, entry 2: there is an empty tag"}},
		"decoys": {environ: []string{"BUSYBODY_DECOYS=ssh,:22,ssh:22:23,tcp:65536,tcp:-1,tcp:5,http:5,"},
			want: []string{"entry 1: a decoy's port", "entry 2: a decoy's type", "entry 3: a decoy's port",
				"entry 4: a decoy's port", "entry 5: a decoy's port", "entry 7: port 5 is used",
				"entry 8: a decoy's type", "entry 8: a decoy's port"}},
	} {
		t.Run(name, func(t *testing.T) {
			environ := append([]string{"BUSYBODY_TOKEN=x"}, tt.environ...)
			if !strings.Contains(strings.Join(tt.environ, " "), "BUSYBODY_DECOYS") {
				environ = append(environ, "BUSYBODY_DECOYS=ssh:22")
			}
			wantProblems(t, problems(t, path, environ...), tt.want...)
		})
	}
}

func TestLoadUnreadableFile(t *testing.T) {
	environ := []string{"BUSYBODY_TOKEN=x", "BUSYBODY_DECOYS=ssh:22"}

	t.Run("a folder", func(t *testing.T) {
		wantProblems(t, problems(t, t.TempDir(), environ...), "FILE: this is a folder, not a file. Docker creates one")
	})
	t.Run("another reason", func(t *testing.T) {
		inside := filepath.Join(write(t, ""), "busybody.yaml") // A file can't hold another file.
		wantProblems(t, problems(t, inside, environ...), "FILE: can't read this file: not a directory")
	})
	t.Run("an error without a path", func(t *testing.T) {
		if got := readProblem(errors.New("disk on fire")); got != "can't read this file: disk on fire" {
			t.Errorf("got %q", got)
		}
	})
}

// A missing file and unknown variables are fine, but they can be the reason that something else is wrong. So they're
// mentioned then, without being counted as problems.
func TestLoadNotes(t *testing.T) {
	empty, none := write(t, ""), filepath.Join(t.TempDir(), "none.yaml")
	noFile := "\nNote: There is no config file at " + none + ", so only environment variables were used. That's fine if you didn't add one."
	const noDecoys = "there is a problem with the settings: decoys: at least one is required"
	const unknown = "\nNote: These variables start with BUSYBODY_ but aren't settings, so the agent ignores them: BUSYBODY_MOD, BUSYBODY_Z. Check them for typos."
	for name, tt := range map[string]struct {
		path    string
		environ []string
		notes   string
	}{
		"neither":           {empty, nil, ""},
		"no file":           {none, nil, noFile},
		"unknown variables": {empty, []string{"BUSYBODY_Z=1", "BUSYBODY_MOD=1"}, unknown},
		"both":              {none, []string{"BUSYBODY_Z=1", "BUSYBODY_MOD=1"}, unknown + noFile},
	} {
		t.Run(name, func(t *testing.T) {
			environ := append([]string{"BUSYBODY_TOKEN=x"}, tt.environ...)
			_, err := Load(tt.path, environ, host)
			if err == nil {
				t.Fatal("it accepted settings without a decoy")
			}
			if got := err.Error(); !strings.HasPrefix(got, noDecoys) || !strings.HasSuffix(got, tt.notes) ||
				strings.Count(got, "\n") != strings.Count(tt.notes, "\n") {
				t.Errorf("got:\n%s\nwant:\n%s ...%s", got, noDecoys, tt.notes)
			}
		})
	}
}

func TestToken(t *testing.T) {
	for _, bad := range []string{"a b", "a\tb", "a\x00b", "a\x7fb", "tökén", "a\r\nX-Header: b"} {
		c := &checker{}
		c.token(&item{text: bad, where: "here"}, nil)
		wantProblems(t, c.problems, "here: the token has a space or another character")
	}
	// Everything between the space and the delete character is fine.
	good := ""
	for r := ' ' + 1; r < 0x7f; r++ {
		good += string(r)
	}
	c := &checker{}
	if got := c.token(&item{text: good, where: "here"}, nil); got != good || len(c.problems) != 0 {
		t.Errorf("token = %q with problems %q, want %q", got, c.problems, good)
	}
}

func TestHub(t *testing.T) {
	for in, want := range map[string]string{
		"https://hub.example.com":          "https://hub.example.com",
		" https://hub.example.com:8443// ": "https://hub.example.com:8443",
		"HTTPS://192.0.2.1/a/":             "https://192.0.2.1/a",
		"https://[2001:db8::1]:443":        "https://[2001:db8::1]:443",
	} {
		c := &checker{}
		if got := c.hub(&item{text: in}); got != want || c.problems != nil {
			t.Errorf("hub(%q) = %q, %v; want %q", in, got, c.problems, want)
		}
	}
	for in, want := range map[string]string{
		"":                                 "must be an address",
		"hub.example.com":                  "must be an address",
		"http://hub.example.com":           "must be an address",
		"https:hub.example.com":            "must be an address",
		"https://":                         "must be an address",
		"https://hub.example.com:":         "must be an address",
		"https://hub.example.com:0":        "must be an address",
		"https://hub.example.com:70000":    "must be an address",
		"https://hub example.com":          "must be an address",
		"https://192.0.2.300":              "must be an address",
		"https://me:pass@hub.example.com":  "username or password",
		"https://hub.example.com?a=b":      "can't contain ? or #",
		"https://hub.example.com/?":        "can't contain ? or #",
		"https://hub.example.com/#section": "can't contain ? or #",
	} {
		c := &checker{}
		if got := c.hub(&item{text: in, where: "here"}); got != "" {
			t.Errorf("hub(%q) = %q, want nothing", in, got)
		}
		wantProblems(t, c.problems, want)
	}
}

func TestProxy(t *testing.T) {
	path := write(t, "token: "+secret+"\ndecoys: [{ type: ssh, port: 22 }]\n")
	for _, good := range []string{
		"", " ", "http://proxy.example.com:3128", "http://proxy.example.com:3128/", "https://proxy.example.com",
		"socks5://192.0.2.1:1080", "socks5h://proxy:1080", "http://[2001:db8::1]:3128", "proxy.example.com:3128",
		"192.0.2.1:3128", "proxy", "http://user:pass@squid_proxy:3128", "user:pass@proxy:3128",
		"http://user:2024%23%3F%2F@proxy:3128",
	} {
		for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
			if _, err := Load(path, []string{name + "=" + good}, host); err != nil {
				t.Errorf("%s=%q: %v", name, good, err)
			}
		}
	}
	for _, bad := range []string{
		"ftp://" + secret + ":21", "http//" + secret + ":3128", "http:/" + secret + ":3128", "http://" + secret + ":port",
		"http://" + secret + ":0", "http://" + secret + ":", "http://" + secret + ":65536", "http://:3128",
		"http://proxy:3128\n", "http://user:" + secret + "%@proxy:3128", "http://proxy/" + secret, "https://",
		// Go would connect to port 2024 of a machine called user, and the log would show that part of the password.
		"http://user:2024#" + secret + "@proxy:3128", "http://user:2024?" + secret + "@proxy:3128",
		"http://user:2024/" + secret + "@proxy:3128", "user:2024#" + secret + "@proxy:3128", "http://proxy:3128#",
	} {
		for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
			got := problems(t, path, name+"="+bad)
			wantProblems(t, got, name+": this must be the address of a proxy")
			if strings.Contains(got[0], secret) {
				t.Errorf("%s=%q: the message quotes the value: %s", name, bad, got[0])
			}
		}
	}
	// Only the one that Go uses matters.
	if _, err := Load(path, []string{"HTTPS_PROXY=http://proxy", "https_proxy=ftp://x"}, host); err != nil {
		t.Error(err)
	}
	wantProblems(t, problems(t, path, "HTTPS_PROXY=ftp://x", "https_proxy=http://proxy"), "HTTPS_PROXY: ")
}

func TestName(t *testing.T) {
	long := strings.Repeat("a", maxName)
	for _, good := range []string{"a", "7", "fake-db-02", "Fake_DB.example", long} {
		c := &checker{}
		if got := c.name(&item{text: " " + good + " "}, nil); got != good || c.problems != nil {
			t.Errorf("name(%q) = %q, %v", good, got, c.problems)
		}
	}
	for _, bad := range []string{"", "-a", "a-", ".", "a b", "a\nb", "naïve", long + "a"} {
		c := &checker{}
		c.name(&item{text: bad, where: "here"}, nil)
		wantProblems(t, c.problems, "here: name can only have")
	}
	for name, hostname := range map[string]func() (string, error){
		"no hostname":       func() (string, error) { return "", errors.New("none") },
		"unusable hostname": func() (string, error) { return "a b", nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := &checker{}
			c.name(nil, hostname)
			wantProblems(t, c.problems, "name: the machine's hostname can't be used")
		})
	}
}

func TestAddress(t *testing.T) {
	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("a", 61)
	for _, good := range []string{"192.0.2.40", "2001:db8::1", "decoy.example.com", "decoy.example.com.", "db-host-3",
		"3com", longest} {
		c := &checker{}
		if got := c.address(&item{text: " " + good + "\n"}); got != good || c.problems != nil {
			t.Errorf("address(%q) = %q, %v", good, got, c.problems)
		}
	}
	for _, bad := range []string{"", ".", "0.0.0.0", "::", "fe80::1%eth0", "192.0.2.300", "192.0.2", "192.0.2.40:22",
		"https://decoy.example.com", "a..b", "-a.example", "a_b.example", label + "a.example", longest + "a"} {
		c := &checker{}
		c.address(&item{text: bad, where: "here"})
		wantProblems(t, c.problems, "here: address must be")
	}
}

func TestTagLength(t *testing.T) {
	c := &checker{}
	longest := strings.Repeat("a", maxTag)
	got := c.tags([]item{{text: longest}, {text: longest + "a", where: "here"}})
	if !reflect.DeepEqual(got, []string{longest}) {
		t.Errorf("got %q", got)
	}
	wantProblems(t, c.problems, "here: a tag can be up to 128 bytes")
}

func TestErrorMessage(t *testing.T) {
	one := &Error{Problems: []string{"a"}}
	if got, want := one.Error(), "there is a problem with the settings: a"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	two := &Error{Problems: []string{"a", "b"}, Notes: []string{"c", "d"}}
	if got, want := two.Error(), "there are 2 problems with the settings:\n  - a\n  - b\nNote: c\nNote: d"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The examples in the docs must work, and mean the same in a file as in variables.
func TestDocsExamples(t *testing.T) {
	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	example := func(language string) string {
		_, rest, _ := strings.Cut(string(doc), "```"+language+"\n")
		code, _, found := strings.Cut(rest, "```")
		if !found {
			t.Fatalf("the docs have no %s example", language)
		}
		return code
	}
	want := Config{Token: NewSecret(secret), Hub: DefaultHub, Name: "fake-db-02", Tags: []string{"env=prod", "team=data"},
		Mode: ModeAuto, Decoys: []Decoy{{SSH, 22}, {TCP, 5432}, {UDP, 161}, {HTTP, 8080}}}

	fromFile, err := Load(write(t, example("yaml")), []string{"BUSYBODY_TOKEN=" + secret}, host)
	if err != nil || !reflect.DeepEqual(fromFile, want) {
		t.Errorf("file example: got %+v, %v; want %+v", fromFile, err, want)
	}
	variables := strings.Split(strings.ReplaceAll(example("sh"), "<your token>", secret), "\n")
	fromEnv, err := Load(write(t, ""), variables, host)
	if err != nil || !reflect.DeepEqual(fromEnv, want) {
		t.Errorf("variables example: got %+v, %v; want %+v", fromEnv, err, want)
	}

	// The table has an example of every setting.
	var environ []string
	for _, m := range regexp.MustCompile("(?m)^\\| `[a-z]+` +\\| `([A-Z_]+)` +\\|[^|]+\\| `([^`]+)` +\\|").FindAllStringSubmatch(string(doc), -1) {
		environ = append(environ, m[1]+"="+m[2])
	}
	want = Config{Token: NewSecret("bb_agt_ExampleToken1234"), Hub: DefaultHub, Name: "fake-db-02", Address: "db-02.example.com",
		Tags: []string{"env=prod", "team=data"}, Mode: ModeListener, Decoys: []Decoy{{SSH, 22}, {TCP, 5432}}}
	fromTable, err := Load(write(t, ""), environ, host)
	if err != nil || !reflect.DeepEqual(fromTable, want) {
		t.Errorf("examples in the table: got %+v, %v; want %+v", fromTable, err, want)
	}
}

// The token must never show up in an error, whichever setting it was pasted into by mistake.
func TestErrorsNeverContainTheToken(t *testing.T) {
	for _, file := range []string{
		"token " + secret, "token: " + secret + " x", "token: [" + secret + "]", "token: *" + secret,
		"token: ${" + secret + "}", "token: '" + secret, "token: \"" + secret + "\\q\"", "- " + secret,
		secret + ": x", secret + ": x\n" + secret + ": x", "hub: https://" + secret + "@hub.example.com",
		"hub: " + secret, "hub: https://%" + secret, "name: " + secret + "-", "address: " + secret, "mode: " + secret,
		"tags: " + secret, "tags: ['" + secret + ",']", "decoys: " + secret, "decoys: [" + secret + "]",
		"decoys: [{ " + secret + ": 1 }]", "decoys: [{ type: " + secret + ", port: " + secret + " }]",
	} {
		_, err := Load(write(t, file), nil, host)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("file %q gives the error %v", file, err)
		}
	}
	for _, setting := range []string{"HUB", "NAME", "ADDRESS", "MODE", "DECOYS", "TYPO", "TOKEN"} {
		_, err := Load(write(t, ""), []string{"BUSYBODY_" + setting + "=" + secret + " -"}, host)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("BUSYBODY_%s gives the error %v", setting, err)
		}
	}
}

// Whatever the file and variables hold, Load must not crash, and must return either settings that are safe
// to use or an error that doesn't contain the token.
func FuzzLoad(f *testing.F) {
	f.Add("token: "+secret+"\ndecoys: [{ type: ssh, port: 22 }]\n", "https://hub.example.com", "a,b", "tcp:1,udp:1")
	f.Add("a: &a [*a]\n---\n", "https://%zz", ",", ":")
	f.Add("token: ${BUSYBODY_NAME}\ntags: {a: b}\n", "", "\x00", "ssh")
	f.Fuzz(func(t *testing.T, file, hub, tags, decoys string) {
		path := write(t, file)
		cfg, err := Load(path, []string{"BUSYBODY_HUB=" + hub, "BUSYBODY_TAGS=" + tags, "BUSYBODY_DECOYS=" + decoys}, host)
		if err != nil {
			if strings.Contains(err.Error(), "bb_agt_") {
				t.Errorf("the error contains the token: %v", err)
			}
			return
		}
		if token := cfg.Token.Reveal(); token == "" || strings.ContainsAny(token, " \r\n") {
			t.Errorf("unsafe token %q", token)
		}
		if !strings.HasPrefix(cfg.Hub, "https://") {
			t.Errorf("hub %q isn't HTTPS", cfg.Hub)
		}
		if len(cfg.Decoys) == 0 {
			t.Error("no decoys")
		}
		for _, d := range cfg.Decoys {
			if d.Port == 0 {
				t.Errorf("decoy without a port: %+v", d)
			}
		}
	})
}
