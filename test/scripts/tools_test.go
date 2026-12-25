package scripts

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// tool returns the line with which a real script runs its Go tool. The version in it changes by itself.
func tool(t *testing.T, script, pattern string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(folder, script))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^exec (go run ` + pattern + `@v\d+\.\d+\.\d+) `).FindStringSubmatch(string(data))
	if found == nil {
		t.Fatalf("%s doesn't run %s", script, pattern)
	}
	return found[1]
}

func TestStaticcheck(t *testing.T) {
	p := newPlace(t)
	p.fake(map[string]string{"go": "echo found a mistake; exit 1"})
	p.want(outcome{false, "found a mistake"}, "staticcheck.sh")
	p.fake(map[string]string{"go": ""})
	p.want(outcome{ok: true}, "staticcheck.sh")
	run := tool(t, "staticcheck.sh", "honnef.co/go/tools/cmd/staticcheck") + " -tags e2e ./..."
	equal(t, "calls", p.calls(), []string{run, run})
}

// tools returns a place with three scripts, of which a and b run a tool. The newest version of both is v2.0.0. go decides
// what else go does.
func tools(t *testing.T, now string) *place {
	t.Helper()
	p := newPlace(t)
	// The script edits what it finds here, so these can't be the real ones.
	if err := os.Remove(filepath.Join(p.dir, "work/.github/scripts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(p.dir, "work/.github/scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(folder + "/update-tools.sh")
	if err != nil {
		t.Fatal(err)
	}
	p.write("work/.github/scripts/update-tools.sh", string(script))
	p.write("work/.github/scripts/a.sh", toolA+"v1.9.0 \"$@\" ./...\n")
	p.write("work/.github/scripts/b.sh", toolB+"v2.0.0-rc.1 -x ./...\n")
	p.write("work/.github/scripts/none.sh", "#!/bin/sh\n# go run example.com/c@v1.0.0 x\necho none >>\"$PLACE/calls\"\n")
	p.fake(map[string]string{"go": `case "$*" in ` + now + `
*" example.com/a/tools@latest" | *" example.com/b@latest") echo v2.0.0;;
"list "*) echo "$5 isn't a module"; exit 1;; esac`})
	return p
}

const (
	toolA = "#!/bin/sh\nexec go run example.com/a/tools/cmd/a@"
	toolB = "#!/bin/sh\nexec go run example.com/b@"
)

func TestUpdateTools(t *testing.T) {
	const newA, newB = "v2.0.0 \"$@\" ./...\n", "v2.0.0 -x ./...\n"
	const oldA, oldB = "v1.9.0 \"$@\" ./...\n", "v2.0.0-rc.1 -x ./...\n"
	const list = "go list -m -f {{.Version}} example.com/"
	findA := []string{list + "a/tools/cmd/a@latest", list + "a/tools/cmd@latest", list + "a/tools@latest"}
	runA, findB, runB := "go run example.com/a/tools/cmd/a@v2.0.0 ./...", list+"b@latest", "go run example.com/b@v2.0.0 -x ./..."
	each(t, map[string]struct {
		now   string
		a, b  string
		calls []string
		outcome
	}{
		"both are new": {"", newA, newB, slices.Concat(findA, []string{runA, findB, runB}), outcome{true, "Updated example.com/a/tools/cmd/a@v1.9.0 to v2.0.0."}},
		"one is up to date": {`*" example.com/a/tools@latest") echo v1.9.0;;`, oldA, newB,
			slices.Concat(findA, []string{findB, runB}), outcome{true, "Updated example.com/b@v2.0.0-rc.1 to v2.0.0."}},
		"both are up to date": {`*" example.com/a/tools@latest") echo v1.9.0;; *" example.com/b@latest") echo v2.0.0-rc.1;;`, oldA, oldB,
			slices.Concat(findA, []string{findB}), outcome{ok: true}},
		// One that doesn't work must not hold up the other.
		"the new one finds a problem": {`*"a@v2.0.0 "*) echo a mistake; exit 1;;`, oldA, newB, slices.Concat(findA, []string{runA, findB, runB}),
			outcome{false, "a mistake\nexample.com/a/tools/cmd/a@v2.0.0 doesn't pass, so v1.9.0 stays."}},
		"the last one finds a problem": {`*"b@v2.0.0 "*) exit 1;;`, newA, oldB, slices.Concat(findA, []string{runA, findB, runB}),
			outcome{false, "example.com/b@v2.0.0 doesn't pass, so v2.0.0-rc.1 stays."}},
		"it can't look": {`*"/a/tools@latest") echo no network; exit 1;;`, oldA, newB,
			slices.Concat(findA, []string{list + "a@latest", "go list -m -f {{.Version}} example.com@latest", findB, runB}),
			outcome{false, "Can't find the newest version of example.com/a/tools/cmd/a."}},
	}, func(t *testing.T, c struct {
		now   string
		a, b  string
		calls []string
		outcome
	}) {
		p := tools(t, c.now)
		p.want(c.outcome, "update-tools.sh")
		equal(t, "calls", p.calls(), c.calls)
		for name, want := range map[string]string{"a.sh": toolA + c.a, "b.sh": toolB + c.b} {
			if got := p.read("work/.github/scripts/" + name); got != want {
				t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
			}
		}
	})
}

// A Go tool with its version anywhere else would never be updated.
func TestEveryToolIsInAScriptOfItsOwn(t *testing.T) {
	pinned := regexp.MustCompile(`\bgo (run|install|get) [^\s"$]+@v?\d`)
	workflows, _ := filepath.Glob("../../.github/workflows/*")
	scripts, _ := filepath.Glob(folder + "/*")
	if len(workflows) == 0 || len(scripts) == 0 {
		t.Fatal("found no workflows or scripts")
	}
	found := 0
	for _, file := range slices.Concat(workflows, scripts) {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		lines := 0
		for line := range strings.Lines(string(data)) {
			if !pinned.MatchString(line) {
				continue
			}
			lines++
			if !strings.HasPrefix(line, "exec go run ") || !strings.HasSuffix(file, ".sh") || lines > 1 {
				t.Errorf("%s: %q needs a script of its own that starts it with exec, so that update-tools.sh updates it", file, line)
			}
		}
		found += lines
	}
	if found < 2 {
		t.Errorf("found %d tools, want at least staticcheck and govulncheck", found)
	}
}
