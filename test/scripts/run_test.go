package scripts

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const folder = "../../.github/scripts"

// trace is where bash writes the lines it runs.
var trace string

// TestMain fails if any line of any script never ran, like the coverage check does for Go.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "scripts")
	if err != nil {
		panic(err)
	}
	trace = filepath.Join(dir, "trace")
	code := m.Run()
	if some := flag.Lookup("test.run").Value.String() != "" || flag.Lookup("test.list").Value.String() != "" || flag.Lookup("test.fuzz").Value.String() != ""; code == 0 && !some {
		missed, err := missedLines()
		if err != nil {
			panic(err)
		}
		for _, line := range missed {
			fmt.Println("No test runs", line)
			code = 1
		}
	}
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// These lines do nothing by themselves, so bash doesn't report them.
var nothingToRun = regexp.MustCompile(`^\s*(#.*|fi|else|then|do|done.*|esac|[{}].*|\w+\(\) \{)?$`)

// missedLines returns the lines of the scripts that no test ran.
func missedLines() ([]string, error) {
	data, err := os.ReadFile(trace)
	if err != nil {
		return nil, err
	}
	ran := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\++ @(\S+:\d+)@`).FindAllStringSubmatch(string(data), -1) {
		ran[m[1]] = true
	}
	files, err := filepath.Glob(folder + "/*")
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("found no scripts: %v", err)
	}
	var missed []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		lines := strings.Split(string(data), "\n")
		for i := 0; i < len(lines); i++ {
			first := i
			did := ran[fmt.Sprint(filepath.Base(file), ":", i+1)]
			// One command can take several lines. Bash reports only one of them.
			for i+1 < len(lines) && !nothingToRun.MatchString(lines[first]) && continues(lines[i]) {
				i++
				did = did || ran[fmt.Sprint(filepath.Base(file), ":", i+1)]
			}
			if !did && !nothingToRun.MatchString(lines[first]) {
				missed = append(missed, fmt.Sprintf("%s:%d: %s", filepath.Base(file), first+1, strings.TrimSpace(lines[first])))
			}
		}
	}
	return missed, nil
}

func continues(line string) bool {
	return strings.HasSuffix(line, `\`) || strings.HasSuffix(line, "|") || strings.Contains(line, "=(") && !strings.HasSuffix(line, ")")
}

// place is a folder to run a script in, with stand-ins for the programs that it must not really call.
type place struct {
	t   *testing.T
	dir string
	env []string
}

func newPlace(t *testing.T) *place {
	t.Helper()
	p := &place{t: t, dir: t.TempDir()}
	scripts, err := filepath.Abs(folder)
	if err != nil {
		t.Fatal(err)
	}
	// Go reuses a test's result until a file that the test read changes. It doesn't know what bash reads.
	files, _ := filepath.Glob(folder + "/*")
	for _, file := range files {
		if _, err := os.ReadFile(file); err != nil {
			t.Fatal(err)
		}
	}
	p.write("bash-env", "PS4='+ @${BASH_SOURCE##*/}:${LINENO}@ '\nexec 9>>"+trace+"\nBASH_XTRACEFD=9\nset -x\n")
	for _, dir := range []string{"bin", "work/.github"} {
		if err := os.MkdirAll(filepath.Join(p.dir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(scripts, filepath.Join(p.dir, "work/.github/scripts")); err != nil {
		t.Fatal(err)
	}
	p.env = append(os.Environ(), "BASH_ENV="+p.dir+"/bash-env", "PLACE="+p.dir, "PATH="+p.dir+"/bin:"+os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	return p
}

// write creates or replaces a file in the place, and read reads one. The script runs in the folder "work".
func (p *place) write(name, content string) {
	p.t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, name), []byte(content), 0o755); err != nil {
		p.t.Fatal(err)
	}
}

func (p *place) read(name string) string {
	p.t.Helper()
	data, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		p.t.Fatal(err)
	}
	return string(data)
}

// fake puts stand-ins for programs in the place. Each is a line of shell that decides on the answer. Every call
// is noted, and call number $FAIL_AT fails.
func (p *place) fake(programs map[string]string) {
	p.t.Helper()
	for name, answer := range programs {
		p.write("bin/"+name, `#!/bin/sh
echo "`+name+` $*" >>"$PLACE/calls"
[ "$(wc -l <"$PLACE/calls")" != "$FAIL_AT" ] || exit 1
`+answer+"\n")
	}
}

// calls returns the calls to the stand-ins since the last time.
func (p *place) calls() []string {
	p.t.Helper()
	calls := strings.Split(strings.TrimSpace(p.read("calls")), "\n")
	p.write("calls", "")
	if calls[0] == "" {
		return nil
	}
	return calls
}

// run runs a script. It returns what it printed, and whether it succeeded.
func (p *place) run(script string, args ...string) (string, bool) {
	p.t.Helper()
	return p.command(".github/scripts/"+script, args...)
}

func (p *place) command(name string, args ...string) (string, bool) {
	p.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = filepath.Join(p.dir, "work"), p.env
	out, err := cmd.CombinedOutput()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		p.t.Fatal(err)
	}
	return strings.TrimSpace(string(out)), err == nil
}

// git runs git, which must work.
func (p *place) git(args ...string) string {
	p.t.Helper()
	out, ok := p.command("git", args...)
	if !ok {
		p.t.Fatalf("git %s: %s", strings.Join(args, " "), out)
	}
	return out
}

// outcome is what a script must do. says is a part of what it prints.
type outcome struct {
	ok   bool
	says string
}

func (p *place) want(want outcome, script string, args ...string) string {
	p.t.Helper()
	out, ok := p.run(script, args...)
	if ok != want.ok || !strings.Contains(out, want.says) {
		p.t.Errorf("%s %q: succeeded = %v and printed:\n%s\nwant %v and %q", script, args, ok, out, want.ok, want.says)
	}
	return out
}

// failAtEveryCall runs a script again and again, with each of its calls failing once. The script must then fail
// too, and call nothing after it. check looks at what it left behind, and call is the one that failed. calls must be
// how many the script makes, so that none is left out.
func failAtEveryCall(t *testing.T, calls int, newPlace func() *place, check func(p *place, call int), script string, args ...string) {
	t.Helper()
	for i := 1; i <= calls; i++ {
		p := newPlace()
		p.env = append(p.env, fmt.Sprint("FAIL_AT=", i))
		out, ok := p.run(script, args...)
		if made := p.calls(); ok || len(made) != i {
			t.Errorf("call %d failed, but the script succeeded = %v and called %q. It printed:\n%s", i, ok, made, out)
		}
		check(p, i)
	}
	p := newPlace()
	if out, ok := p.run(script, args...); !ok {
		t.Errorf("without a failure, %s failed too:\n%s", script, out)
	}
	if made := p.calls(); len(made) != calls {
		t.Errorf("%s makes %d calls, but the test lets %d fail: %q", script, len(made), calls, made)
	}
}

func equal(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n  %s\nwant:\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func each[T any](t *testing.T, cases map[string]T, test func(t *testing.T, c T)) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		t.Run(name, func(t *testing.T) { test(t, cases[name]) })
	}
}
