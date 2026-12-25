package docs

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/busybody-dev/agent/internal/config"
	"github.com/busybody-dev/agent/internal/protocol"
)

const (
	protocolDoc = "protocol.md"
	configDoc   = "configuration.md"
)

// limits are the constants that the docs mention, and the sentences that do. In a sentence, [value] stands for the
// constant as it is. [seconds], [minutes], [KiB] and [MiB] stand for the constant in that unit, such as "10 seconds".
var limits = map[string][]sentence{
	"config.DefaultHub":  {{protocolDoc, "under the configured `hub` address (`[value]` by default)"}},
	"config.DefaultPath": {{configDoc, "The agent reads `[value]`:"}},
	"config.envPrefix":   {{configDoc, "Each variable is `[value]` and the setting's name."}},

	"decoy.partialAfter": {
		{protocolDoc, "If a TCP connection is still open after [seconds],"},
		{protocolDoc, "If the first attempt takes longer than [seconds],"},
	},
	"decoy.maxDuration": {{configDoc, "They close a connection after [seconds],"}},
	"decoy.MaxConns":    {{configDoc, "Each one keeps at most [value] connections open at once,"}},
	"protocol.MaxCapture": {
		{protocolDoc, "Those bytes, up to the first [KiB]."},
		{configDoc, "once it has sent more than the [KiB] a hit can hold."},
	},
	"sshdecoy.version": {{configDoc, "An `ssh` decoy looks like [software]."}},
	"agent.retryEvery": {{configDoc, "the agent tries again every [seconds]."}},
	"icmp.every":       {{protocolDoc, "reports them as one hit a [minutes]."}},
	"icmp.maxSources":  {{protocolDoc, "The agent counts at most [value] sources at once"}},

	"hubclient.path":           {{protocolDoc, "POST [value] "}},
	"hubclient.maxBody":        {{protocolDoc, "A body is at most [MiB],"}},
	"hubclient.requestTimeout": {{protocolDoc, "Each request times out after [seconds]."}},
	"hubclient.heartbeatEvery": {
		{protocolDoc, "The agent sends a heartbeat when it starts and then every [seconds]."},
		{protocolDoc, "They ignore `Retry-After`, and keep going out every [seconds]."},
	},
	"hubclient.firstRetry":    {{protocolDoc, "Tries again after [seconds], doubling"}},
	"hubclient.maxRetry":      {{protocolDoc, "doubling up to [seconds],"}},
	"hubclient.rejectedRetry": {{protocolDoc, "Keeps its hits and tries again every [minutes] |"}},
	"hubclient.maxRetryAfter": {{protocolDoc, "Waits as long as `Retry-After` says, up to [minutes] |"}},
	"hubclient.flushTime":     {{protocolDoc, "When the agent stops, it tries for up to [seconds] to send what's left."}},
	"hubclient.maxQueue":      {{protocolDoc, "Hits wait in a queue in memory, of at most [MiB]."}},
	"hubclient.warnAfter":     {{protocolDoc, "when hits have kept failing for a [minutes] and none got through."}},
}

type sentence struct{ doc, text string }

// undocumented are the constants that nobody who runs the agent or writes a receiver needs to know about. When you add
// a constant, add it here or to limits.
var undocumented = []string{
	// The message about a wrong setting says these.
	"config.maxName", "config.maxTag",
	"config.settingNames", "config.hidden",
	"agent.stopTime", "agent.ownFiles", "agent.decoyFiles",
	"decoy.firstDelay", "decoy.maxDelay", "httpdecoy.reply",
	"health.answerTime", "health.healthy", "health.interval", "health.maxMessage", "health.retryTime", "health.spare",
	"hubclient.hitsPart", "hubclient.heartbeatsPart", "hubclient.idleTime", "hubclient.itemOverhead",
	"icmp.echoIPv4", "icmp.echoIPv6",
	"packet.arrivedOn", "packet.buffer", "packet.loopback", "packet.maxPacket", "packet.netRaw",
	"packet.FlagsAt", "packet.FIN", "packet.SYN", "packet.RST", "packet.PSH", "packet.ACK", "packet.URG", "packet.ECE",
	"packet.CWR", "packet.tcpNeeded",
}

// sourceCode is what the code declares, by its name with the package in front.
type sourceCode struct {
	constants map[string]constant.Value
	// values are the constants of a type of their own, such as every config.Mode.
	values map[string][]string
	// structs are the names of the fields. A field with a JSON name goes by that.
	structs map[string][]string
}

// code reads the source, because the limits aren't exported and a test can't list what a package declares otherwise.
var code = sync.OnceValues(func() (sourceCode, error) {
	c := sourceCode{map[string]constant.Value{}, map[string][]string{}, map[string][]string{}}
	fset := token.NewFileSet()
	packages := map[string][]*ast.File{}
	err := filepath.WalkDir("../../internal", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], file)
		return err
	})
	if err != nil {
		return c, err
	}
	check := types.Config{Importer: importer.ForCompiler(fset, "source", nil), IgnoreFuncBodies: true}
	for dir, files := range packages {
		pkg, err := check.Check(dir, fset, files, nil)
		if err != nil {
			return c, err
		}
		for _, name := range pkg.Scope().Names() {
			c.add(pkg, pkg.Scope().Lookup(name))
		}
	}
	return c, nil
})

func (c sourceCode) add(pkg *types.Package, object types.Object) {
	name := pkg.Name() + "." + object.Name()
	switch object := object.(type) {
	case *types.Const:
		if typ, ok := object.Type().(*types.Named); ok && typ.Obj().Pkg() == pkg {
			name = pkg.Name() + "." + typ.Obj().Name()
			c.values[name] = append(c.values[name], text(object.Val()))
			return
		}
		c.constants[name] = object.Val()
	case *types.TypeName:
		structure, ok := object.Type().Underlying().(*types.Struct)
		if !ok {
			return
		}
		fields := []string{}
		for i := range structure.NumFields() {
			field, _, _ := strings.Cut(reflect.StructTag(structure.Tag(i)).Get("json"), ",")
			if field == "" {
				field = structure.Field(i).Name()
			}
			fields = append(fields, field)
		}
		c.structs[name] = fields
	}
}

func source(t *testing.T) sourceCode {
	t.Helper()
	c, err := code()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func text(value constant.Value) string {
	if value.Kind() == constant.String {
		return constant.StringVal(value)
	}
	return value.ExactString()
}

func read(t *testing.T, doc string) string {
	t.Helper()
	data, err := os.ReadFile("../../docs/" + doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

var software = regexp.MustCompile(`^SSH-2\.0-([A-Za-z]+)_\S+ ([A-Za-z]+)-`)

// fill puts the constant into the sentence.
func fill(t *testing.T, name, sentence string, value constant.Value) string {
	t.Helper()
	for unit, size := range map[string]int64{
		"seconds": int64(time.Second), "minutes": int64(time.Minute), "KiB": 1 << 10, "MiB": 1 << 20,
	} {
		if !strings.Contains(sentence, "["+unit+"]") {
			continue
		}
		n, exact := constant.Int64Val(value)
		if !exact || n%size != 0 {
			t.Errorf("%s isn't a whole number of %s, so change the unit in limits", name, unit)
		}
		if n /= size; n == 1 {
			unit = strings.TrimSuffix(unit, "s")
		}
		sentence = regexp.MustCompile(`\[[a-zA-Z]+\]`).ReplaceAllString(sentence, fmt.Sprint(n, " ", unit))
		return regexp.MustCompile(`\b(a|every) 1 `).ReplaceAllString(sentence, "$1 ")
	}
	if name := software.FindStringSubmatch(text(value)); name != nil {
		sentence = strings.ReplaceAll(sentence, "[software]", name[1]+" on "+name[2])
	}
	return strings.ReplaceAll(sentence, "[value]", text(value))
}

func TestLimits(t *testing.T) {
	oneLine := map[string]string{}
	for _, doc := range []string{protocolDoc, configDoc} {
		oneLine[doc] = strings.Join(strings.Fields(read(t, doc)), " ")
	}
	constants := source(t).constants
	for name, value := range constants {
		sentences, documented := limits[name]
		if documented == slices.Contains(undocumented, name) {
			t.Errorf("add the constant %s to either limits or undocumented", name)
		}
		for _, s := range sentences {
			if want := fill(t, name, s.text, value); !strings.Contains(oneLine[s.doc], want) {
				t.Errorf("docs/%s should say %q, to match the constant %s", s.doc, want, name)
			}
		}
	}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(limits)), undocumented) {
		if _, ok := constants[name]; !ok {
			t.Errorf("the code doesn't have the constant %s", name)
		}
	}
}

// table returns the rows of the first table after the heading, without its first two lines.
func table(t *testing.T, doc, heading string) [][]string {
	t.Helper()
	_, rest, found := strings.Cut(read(t, doc), "\n"+heading+"\n")
	if !found {
		t.Fatalf("docs/%s has no %q", doc, heading)
	}
	var rows [][]string
	for line := range strings.Lines(rest) {
		if !strings.HasPrefix(line, "|") {
			if rows != nil {
				break
			}
			continue
		}
		cells := strings.Split(strings.Trim(line, "| \n"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		rows = append(rows, cells)
	}
	if len(rows) < 3 {
		t.Fatalf("docs/%s has no table after %q", doc, heading)
	}
	return rows[2:]
}

var quoted = regexp.MustCompile("`([^`]+)`")

// names returns what the first column names.
func names(rows [][]string) []string {
	var all []string
	for _, row := range rows {
		for _, name := range quoted.FindAllStringSubmatch(row[0], -1) {
			all = append(all, name[1])
		}
	}
	return all
}

// inCell returns the names in the last cell of the row for a field, up to the end of the first sentence, or in brackets.
func inCell(t *testing.T, rows [][]string, field string) []string {
	t.Helper()
	for _, row := range rows {
		if row[0] != "`"+field+"`" {
			continue
		}
		cell, _, _ := strings.Cut(row[len(row)-1], ". ")
		var all []string
		for _, name := range quoted.FindAllStringSubmatch(cell, -1) {
			if name[1] != "proto" {
				all = append(all, name[1])
			}
		}
		return all
	}
	t.Fatalf("the table has no %s", field)
	return nil
}

func same(t *testing.T, what string, docs, code []string) {
	t.Helper()
	docs, code = slices.Sorted(slices.Values(docs)), slices.Sorted(slices.Values(code))
	if !slices.Equal(docs, code) {
		t.Errorf("%s: the docs have %q, and the code has %q", what, docs, code)
	}
}

// Every value that a field or setting can have.
func TestValues(t *testing.T) {
	hits := table(t, protocolDoc, "## Hits")
	documented := map[string][]string{
		"config.Mode":          inCell(t, table(t, configDoc, "## Settings"), "mode"),
		"config.DecoyType":     names(table(t, configDoc, "## Decoys")),
		"protocol.Via":         inCell(t, hits, "via"),
		"protocol.Proto":       inCell(t, hits, "dest"),
		"protocol.LoginMethod": inCell(t, table(t, protocolDoc, "### Logins"), "method"),
		"protocol.Status":      inCell(t, table(t, protocolDoc, "## Heartbeats"), "decoys"),
	}
	for typ, values := range source(t).values {
		if typ == "hubclient.kind" { // A test in that package compares it with the docs.
			continue
		}
		docs, ok := documented[typ]
		if !ok {
			t.Errorf("compare the values of %s with the docs here", typ)
		}
		same(t, typ, docs, values)
		delete(documented, typ)
	}
	if len(documented) > 0 {
		t.Errorf("the code doesn't have these any more: %v", documented)
	}

	events := inCell(t, table(t, protocolDoc, "## Events"), "event")
	same(t, "events", events, []string{protocol.NewHit(time.Now()).Event, protocol.NewHeartbeat(time.Now()).Event})

	var modes []string
	_, section, _ := strings.Cut(read(t, configDoc), "\n## Mode\n")
	section, _, _ = strings.Cut(section, "\n## ")
	for _, m := range regexp.MustCompile("(?m)^- \\*\\*`([a-z]+)`\\*\\*").FindAllStringSubmatch(section, -1) {
		modes = append(modes, m[1])
	}
	same(t, "modes", modes, source(t).values["config.Mode"])
}

// Every field that the agent sends, and no other.
func TestFields(t *testing.T) {
	common := names(table(t, protocolDoc, "## Events"))
	var hit, from []string
	for _, name := range names(table(t, protocolDoc, "## Hits")) {
		name, field, nested := strings.Cut(name, ".")
		if nested {
			from = append(from, field)
		}
		if !slices.Contains(hit, name) {
			hit = append(hit, name)
		}
	}
	login := names(table(t, protocolDoc, "### Logins"))

	// The smaller ones have no table, so they come from the examples.
	examples := map[string]map[string]bool{}
	seen := func(what string, values ...any) {
		if examples[what] == nil {
			examples[what] = map[string]bool{}
		}
		for _, value := range values {
			for field := range value.(map[string]any) {
				examples[what][field] = true
			}
		}
	}
	for _, m := range regexp.MustCompile("(?s)```json\n(.*?)```").FindAllStringSubmatch(read(t, protocolDoc), -1) {
		var event map[string]any
		if err := json.Unmarshal([]byte(m[1]), &event); err != nil {
			t.Fatal(err)
		}
		switch event["event"] {
		case "heartbeat":
			seen("status", event["decoys"].([]any)...)
		case "hit":
			if event["decoy"] != nil {
				seen("decoy", event["decoy"])
			}
			seen("dest", event["dest"])
			what := fmt.Sprint(event["via"], " ", event["dest"].(map[string]any)["proto"])
			if event["detail"].(map[string]any)["flags"] != nil {
				what += " with flags"
			}
			seen(what, event["detail"])
		}
	}
	example := func(what string) []string { return slices.Collect(maps.Keys(examples[what])) }

	documented := map[string][]string{
		"protocol.Hit":         append(hit, common...),
		"protocol.Heartbeat":   append(names(table(t, protocolDoc, "## Heartbeats")), common...),
		"protocol.Source":      from,
		"protocol.Capture":     names(table(t, protocolDoc, "### TCP, UDP and HTTP")),
		"protocol.Login":       login,
		"protocol.Attempt":     {"login"},
		"protocol.Decoy":       example("decoy"),
		"protocol.Dest":        example("dest"),
		"protocol.DecoyStatus": example("status"),
		"protocol.SYN":         example("packet tcp"),
		"protocol.Stealth":     example("packet tcp with flags"),
		"protocol.Echo":        example("packet icmp"),
	}
	for name, fields := range source(t).structs {
		if !strings.HasPrefix(name, "protocol.") {
			continue
		}
		docs, ok := documented[name]
		if !ok {
			t.Errorf("compare the fields of %s with the docs here", name)
		}
		same(t, name, docs, fields)
		delete(documented, name)
	}
	if len(documented) > 0 {
		t.Errorf("the code doesn't have these any more: %v", documented)
	}
}

// Every setting, with its variable and default.
func TestSettings(t *testing.T) {
	rows := table(t, configDoc, "## Settings")
	same(t, "settings", names(rows), source(t).structs["config.settings"])
	_, decoys, _ := strings.Cut(read(t, configDoc), "\ndecoys:\n")
	decoy := regexp.MustCompile(`([a-z]+):`).FindAllStringSubmatch(strings.SplitN(decoys, "\n", 2)[0], -1)
	var fields, options []string
	for _, m := range decoy {
		fields = append(fields, m[1])
	}
	for _, field := range source(t).structs["config.Decoy"] {
		options = append(options, strings.ToLower(field))
	}
	same(t, "settings of a decoy", fields, options)

	const host = "the-hostname"
	needed := map[string]string{"token": "BUSYBODY_TOKEN=x", "decoys": "BUSYBODY_DECOYS=tcp:1"}
	load := func(without string) (config.Config, error) {
		var environ []string
		for name, variable := range needed {
			if name != without {
				environ = append(environ, variable)
			}
		}
		return config.Load("/nonexistent", environ, func() (string, error) { return host, nil })
	}
	defaults, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		name := strings.Trim(row[0], "`")
		if want := "`BUSYBODY_" + strings.ToUpper(name) + "`"; row[1] != want {
			t.Errorf("%s: the docs say its variable is %s, want %s", name, row[1], want)
		}
		if _, err := load(name); (err != nil) != strings.HasPrefix(row[2], "Required") {
			t.Errorf("%s: the docs say its default is %q, but without it: %v", name, row[2], err)
		}
		value := fmt.Sprint(reflect.ValueOf(defaults).FieldByName(strings.ToUpper(name[:1]) + name[1:]))
		want, known := map[string]string{
			"Required":                   value,
			"Required, at least one":     value,
			"The machine's hostname":     host,
			"The agent's own IP address": "", // The agent looks it up when it sends a heartbeat.
			"None":                       "[]",
			"`" + value + "`":            value,
		}[row[2]]
		if !known || value != want {
			t.Errorf("%s: the docs say its default is %q, but it's %q", name, row[2], value)
		}
	}
}
