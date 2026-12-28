package scripts

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	oldBase = "golang:1.27.5-trixie@sha256:aaa"
	files   = "FROM --platform=$BUILDPLATFORM %s AS build\nRUN x\nFROM scratch\n"
)

// updatable returns a place with an old base image, where the newest one is version@digest. Images of the
// digests aaa and bbb have the same certificates.
func updatable(t *testing.T, version, digest string) *place {
	t.Helper()
	p := newPlace(t)
	p.write("work/Dockerfile", strings.Replace(files, "%s", oldBase, 1))
	p.write("work/go.mod", "module x\n\ngo 1.27.5\n\nrequire y v1\n")
	p.write("work/CHANGELOG.md", changelog)
	p.fake(map[string]string{
		"curl": `echo '[{"version":"go` + version + `"},{"version":"go1.26.12"}]'`,
		"docker": `case "$*" in *"imagetools inspect golang:` + version + `-trixie "*) echo sha256:` + digest + `;;
"run --rm golang:"*@sha256:aaa" sha256sum "* | *@sha256:bbb" sha256sum "*) echo "same";; "run "*) echo "different";; *) exit 1;; esac`,
	})
	return p
}

func TestUpdateBase(t *testing.T) {
	const goNote = "- The agent is now built with Go 1.27.10.\n"
	const certificates = "- Updated the list of certificate authorities that the image trusts.\n"
	each(t, map[string]struct{ version, digest, notes string }{
		"up to date":                   {"1.27.5", "aaa", ""},
		"nothing in our image changes": {"1.27.5", "bbb", ""},
		"new certificates":             {"1.27.5", "ccc", certificates},
		"new Go":                       {"1.27.10", "bbb", goNote},
		"both":                         {"1.27.10", "ccc", goNote + certificates},
	}, func(t *testing.T, c struct{ version, digest, notes string }) {
		p := updatable(t, c.version, c.digest)
		wantDockerfile, wantMod, wantChangelog := p.read("work/Dockerfile"), p.read("work/go.mod"), changelog
		says := "Everything is up to date."
		if c.notes != "" {
			says = strings.TrimSpace(c.notes)
			wantDockerfile = strings.Replace(files, "%s", "golang:"+c.version+"-trixie@sha256:"+c.digest, 1)
			wantMod = strings.Replace(wantMod, "go 1.27.5", "go "+c.version, 1)
			today := "## " + time.Now().UTC().Format(time.DateOnly) + "\n\n"
			wantChangelog = strings.Replace(changelog, "## 2026-11-25\n\n", today+c.notes+"\n## 2026-11-25\n\n", 1)
		}
		p.want(outcome{true, says}, "update-base.sh")
		for file, want := range map[string]string{"Dockerfile": wantDockerfile, "go.mod": wantMod, "CHANGELOG.md": wantChangelog} {
			if got := p.read("work/" + file); got != want {
				t.Errorf("%s:\n%s\nwant:\n%s", file, got, want)
			}
		}
	})
}

// A second update on the same day goes under the same date.
func TestUpdateBaseUnderTodaysDate(t *testing.T) {
	p := updatable(t, "1.27.10", "bbb")
	today := "## " + time.Now().UTC().Format(time.DateOnly) + "\n\n"
	p.write("work/CHANGELOG.md", "# Changelog\n\n"+today+"- Earlier today.\n")
	p.want(outcome{ok: true}, "update-base.sh")
	if got, want := p.read("work/CHANGELOG.md"), "# Changelog\n\n"+today+"- The agent is now built with Go 1.27.10.\n- Earlier today.\n"; got != want {
		t.Errorf("changelog:\n%s\nwant:\n%s", got, want)
	}
}

// If it can't find out whether there is an update, it must say so instead of "up to date".
func TestUpdateBaseFails(t *testing.T) {
	unchanged := func(p *place, _ int) {
		if p.read("work/Dockerfile") != strings.Replace(files, "%s", oldBase, 1) || p.read("work/CHANGELOG.md") != changelog {
			t.Error("it failed, but changed the files")
		}
	}
	// The calls are the list of Go versions, the new image, and the certificates of both.
	failAtEveryCall(t, 4, func() *place { return updatable(t, "1.27.10", "ccc") }, unchanged, "update-base.sh")

	p := updatable(t, "1.27.10", "ccc")
	p.fake(map[string]string{"curl": "echo '[]'"})
	p.want(outcome{ok: false}, "update-base.sh")
	unchanged(p, 0)
	p.write("work/Dockerfile", "FROM scratch\n")
	p.want(outcome{false, "The Dockerfile has no line"}, "update-base.sh")
}

// The real files must look the way the script expects, and use the same version of Go.
func TestRealFiles(t *testing.T) {
	find := func(file, pattern string) string {
		data, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(pattern).FindStringSubmatch(string(data))
		if found == nil {
			t.Fatalf("%s has no %s", file, pattern)
		}
		return found[1]
	}
	image := find("Dockerfile", `(?m)^FROM --platform=\$BUILDPLATFORM golang:([0-9.]+)-trixie@sha256:[0-9a-f]{64} AS build$`)
	if mod := find("go.mod", `(?m)^go ([0-9.]+)$`); mod != image {
		t.Errorf("the Dockerfile uses Go %s, and go.mod %s", image, mod)
	}
	find("CHANGELOG.md", `(?m)^(## \d{4}-\d\d-\d\d)$`)
}

// finding is what govulncheck -json says about one vulnerability. It says it several times, in more and more detail.
func finding(id, module, fixed string) string {
	if fixed != "" {
		fixed = `"fixed_version":"` + fixed + `",`
	}
	start := `{"finding":{"osv":"` + id + `",` + fixed + `"trace":[{"module":"` + module + `","version":"v0.1.0"`
	return start + "}]}}\n" + start + `,"package":"` + module + `/x","function":"F"}]}}` + "\n"
}

// vulnerable returns a place where govulncheck reports this. now is what go does afterwards. The first time it's asked for
// the version of a library, that's still the old one.
func vulnerable(t *testing.T, report, now string) *place {
	t.Helper()
	p := newPlace(t)
	p.write("work/CHANGELOG.md", changelog)
	p.write("report", `{"config":{"protocol_version":"v1.0.0"}}`+"\n"+`{"osv":{"id":"GO-2026-1"}}`+"\n"+report)
	p.fake(map[string]string{"go": `case "$*" in *" -json "*) cat "$PLACE/report";; "list "*)
[ "$(grep -c -x -F "go $*" "$PLACE/calls")" = 1 ] && echo v0.1.0 || echo "v9.${#5}.0";; ` + now + ` esac`})
	return p
}

// scan returns the call to govulncheck, with these options.
func scan(t *testing.T, options string) string {
	return tool(t, "check-vulnerabilities.sh", "golang.org/x/vuln/cmd/govulncheck") + options + " ./..."
}

func TestUpdateLibraries(t *testing.T) {
	const get, list = "go get example.com/", "go list -m -f {{.Version}} example.com/"
	const note = "- Security: updated the library example.com/"
	const affected = `*[0-9]" ./..."*) echo "GO-2026-9 is bad"; exit 3;;`
	each(t, map[string]struct {
		report, now string
		calls       []string
		notes       string
		outcome
	}{
		"nothing is vulnerable": {"", "", nil, "", outcome{ok: true}},
		"any library, and the newest of its fixes": {
			finding("GO-2026-2", "example.com/abc", "v0.10.0") + finding("GO-2026-1", "example.com/abc", "v0.9.0") + finding("GO-2026-3", "example.com/a", "v2.0.0"), "",
			[]string{list + "a", get + "a@>=v2.0.0", list + "abc", get + "abc@>=v0.10.0", list + "a", list + "abc", "go mod tidy"},
			note + "a to v9.13.0, which fixes GO-2026-3.\n" + note + "abc to v9.15.0, which fixes GO-2026-1, GO-2026-2.\n", outcome{ok: true}},
		"the fix isn't in a release yet": {finding("GO-2026-1", "example.com/a", "v0.9.1-0.2026"), `*">="*) exit 1;;`,
			[]string{list + "a", get + "a@>=v0.9.1-0.2026", get + "a@v0.9.1-0.2026", list + "a", "go mod tidy"},
			note + "a to v9.13.0, which fixes GO-2026-1.\n", outcome{ok: true}},
		"Go itself":                            {finding("GO-2026-1", "stdlib", "v1.27.6"), "", nil, "", outcome{ok: true}},
		"Go itself, and it affects the agent":  {finding("GO-2026-1", "stdlib", "v1.27.6"), affected, nil, "", outcome{false, "no update fixes it yet"}},
		"no fix, but the agent doesn't use it": {finding("GO-2026-1", "example.com/a", ""), "", nil, "", outcome{ok: true}},
		"no fix, and it affects the agent":     {finding("GO-2026-9", "example.com/a", ""), affected, nil, "", outcome{false, "GO-2026-9 is bad"}},
		"one with a fix and one without": {finding("GO-2026-1", "example.com/a", "v2.0.0") + finding("GO-2026-9", "example.com/a", ""), affected,
			[]string{list + "a", get + "a@>=v2.0.0", list + "a", "go mod tidy"},
			note + "a to v9.13.0, which fixes GO-2026-1.\n", outcome{false, "no update fixes it yet"}},
	}, func(t *testing.T, c struct {
		report, now string
		calls       []string
		notes       string
		outcome
	}) {
		p := vulnerable(t, c.report, c.now)
		p.want(c.outcome, "update-libraries.sh")
		equal(t, "calls", p.calls(), slices.Concat([]string{scan(t, " -json")}, c.calls, []string{scan(t, "")}))
		want := changelog
		if c.notes != "" {
			today := "## " + time.Now().UTC().Format(time.DateOnly) + "\n\n"
			want = strings.Replace(changelog, "## 2026-11-25\n\n", today+c.notes+"\n## 2026-11-25\n\n", 1)
		}
		if got := p.read("work/CHANGELOG.md"); got != want {
			t.Errorf("changelog:\n%s\nwant:\n%s", got, want)
		}
	})
}

// libraries returns a place with the real go command, and libraries that need each other. Only govulncheck is a stand-in.
func libraries(t *testing.T, report string) *place {
	t.Helper()
	p := vulnerable(t, report, "")
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	p.fake(map[string]string{"go": `case "$*" in *" -json "*) cat "$PLACE/report";; "run "*) ;; *) exec "` + realGo + `" "$@";; esac`})
	p.env = append(p.env, "GOPROXY=file://"+p.dir+"/proxy", "GOSUMDB=off", "GOFLAGS=-modcacherw", "GOMODCACHE="+p.dir+"/cache", "GOWORK=off", "GOTOOLCHAIN=local")
	const newerB = "require example.com/b v1.5.0\n"
	for _, l := range []struct{ name, version, needs string }{
		{"a", "v1.0.0", ""}, {"a", "v1.1.0", newerB},
		{"b", "v1.0.0", ""}, {"b", "v1.1.0", ""}, {"b", "v1.5.0", ""},
		{"c", "v1.0.0", ""}, {"c", "v1.1.0", newerB},
		{"d", "v1.0.0-rc.1", ""}, {"d", "v1.0.0-rc.2", ""}, {"d", "v1.0.0", ""},
	} {
		mod, code := "module example.com/"+l.name+"\n\ngo 1.21\n\n"+l.needs, "package "+l.name+"\n"
		if l.needs != "" {
			code += "\nimport _ \"example.com/b\"\n"
		}
		var archive bytes.Buffer
		z := zip.NewWriter(&archive)
		for file, content := range map[string]string{"go.mod": mod, "code.go": code} {
			w, err := z.Create("example.com/" + l.name + "@" + l.version + "/" + file)
			if err == nil {
				_, err = w.Write([]byte(content))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		dir := "proxy/example.com/" + l.name + "/@v/"
		if err := os.MkdirAll(filepath.Join(p.dir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		p.write(dir+"list", p.read(dir+"list")+l.version+"\n")
		p.write(dir+l.version+".info", `{"Version":"`+l.version+`"}`)
		p.write(dir+l.version+".mod", mod)
		p.write(dir+l.version+".zip", archive.String())
	}
	p.write("work/x.go", "package x\n\nimport (\n\t_ \"example.com/a\"\n\t_ \"example.com/b\"\n\t_ \"example.com/c\"\n\t_ \"example.com/d\"\n)\n")
	p.write("work/go.mod", "module x\n\ngo 1.21\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n\texample.com/c v1.0.0\n\texample.com/d v1.0.0-rc.1\n)\n")
	return p
}

// Libraries can need each other. Updating one must never move another one back, and the notes must have the versions that
// the agent ends up with.
func TestUpdateLibrariesNeverMovesBack(t *testing.T) {
	each(t, map[string]struct{ report, versions, notes string }{
		"an update brings a newer version of the next one": {
			finding("GO-2026-1", "example.com/a", "v1.1.0") + finding("GO-2026-2", "example.com/b", "v1.1.0"),
			"a v1.1.0, b v1.5.0, c v1.0.0, d v1.0.0-rc.1", "a to v1.1.0, which fixes GO-2026-1; b to v1.5.0, which fixes GO-2026-2"},
		"an update brings a newer version of the one before": {
			finding("GO-2026-1", "example.com/b", "v1.1.0") + finding("GO-2026-2", "example.com/c", "v1.1.0"),
			"a v1.0.0, b v1.5.0, c v1.1.0, d v1.0.0-rc.1", "b to v1.5.0, which fixes GO-2026-1; c to v1.1.0, which fixes GO-2026-2"},
		"a pre-release is older than its release": {
			finding("GO-2026-1", "example.com/d", "v1.0.0"),
			"a v1.0.0, b v1.0.0, c v1.0.0, d v1.0.0", "d to v1.0.0, which fixes GO-2026-1"},
		"one fix is in a pre-release and one in its release": {
			finding("GO-2026-1", "example.com/d", "v1.0.0-rc.2") + finding("GO-2026-2", "example.com/d", "v1.0.0"),
			"a v1.0.0, b v1.0.0, c v1.0.0, d v1.0.0", "d to v1.0.0, which fixes GO-2026-1, GO-2026-2"},
	}, func(t *testing.T, c struct{ report, versions, notes string }) {
		p := libraries(t, c.report)
		p.want(outcome{ok: true}, "update-libraries.sh")
		find := func(file, pattern string) (found []string) {
			for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(p.read("work/"+file), -1) {
				found = append(found, m[1])
			}
			return found
		}
		equal(t, "versions", find("go.mod", `(?m)^\texample\.com/(\w v\S+)`), strings.Split(c.versions, ", "))
		equal(t, "notes", find("CHANGELOG.md", `(?m)^- Security: updated the library example\.com/(.*)\.$`), strings.Split(c.notes, "; "))
	})
}

// If the report or an update fails, it must not look as if nothing is vulnerable.
func TestUpdateLibrariesFails(t *testing.T) {
	// The calls are the report, the old version, one that isn't released, the version itself, its number, tidying up and the
	// check.
	for _, i := range []int{1, 2, 4, 5, 6, 7} {
		p := vulnerable(t, finding("GO-2026-1", "example.com/a", "v2.0.0"), `*">="*) exit 1;;`)
		p.env = append(p.env, fmt.Sprint("FAIL_AT=", i))
		p.want(outcome{ok: false}, "update-libraries.sh")
		if calls := p.calls(); len(calls) != i {
			t.Errorf("call %d failed, and it called %q", i, calls)
		}
	}
	p := vulnerable(t, "this isn't JSON", "")
	p.want(outcome{ok: false}, "update-libraries.sh")
	equal(t, "calls", p.calls(), []string{scan(t, " -json")})
}

func TestAddNotesFails(t *testing.T) {
	p := newPlace(t)
	p.want(outcome{false, "usage"}, "add-notes.sh")
	// Without a date, it can't tell where the notes go.
	p.write("work/CHANGELOG.md", "# Changelog\n")
	if out := p.want(outcome{ok: false}, "add-notes.sh", "A note."); strings.Contains(out, "A note.") || p.read("work/CHANGELOG.md") != "# Changelog\n" {
		t.Errorf("it went on, and printed %q", out)
	}
}

// updated returns a repo with a server, where an update waits to be committed. result is what the pipeline says
// about it.
func updated(t *testing.T, result string) *place {
	t.Helper()
	p := history(t)
	p.git("clone", "--quiet", "--bare", ".", "../server")
	p.git("remote", "add", "origin", "../server")
	p.write("work/CHANGELOG.md", changelog+"- An update.\n")
	p.fake(map[string]string{
		"gh":    `case "$*" in "run list"*) echo "` + result + `";; esac`,
		"sleep": "",
	})
	return p
}

func (p *place) server(args ...string) string {
	p.t.Helper()
	return p.git(append([]string{"-C", "../server"}, args...)...)
}

func TestPublishUpdate(t *testing.T) {
	p := updated(t, "success https://example.com/1")
	before := p.server("rev-parse", "main")
	p.want(outcome{ok: true}, "publish-update.sh")
	commit := p.git("rev-parse", "HEAD")
	equal(t, "calls", p.calls(), []string{
		"gh workflow run pipeline.yml --ref automatic-update",
		"sleep 20",
		"gh run list --workflow pipeline.yml --branch automatic-update --commit " + commit + " --limit 1 --json status,conclusion,url" +
			` --jq .[] | select(.status == "completed") | "\(.conclusion) \(.url)"`,
		"gh workflow run pipeline.yml --ref main",
	})
	if main := p.server("rev-parse", "main"); main != commit || p.server("rev-parse", "main~1") != before {
		t.Errorf("main is %s, want the update, %s, on top of %s", main, commit, before)
	}
	if got := p.server("log", "-1", "--format=%an: %s", "main"); got != "github-actions[bot]: Update what the agent is built with" {
		t.Errorf("commit = %s", got)
	}
	if branches := p.server("branch", "--format", "%(refname:short)"); branches != "main" {
		t.Errorf("branches left: %s", branches)
	}
}

func TestPublishUpdateThatDoesNotPass(t *testing.T) {
	for result, says := range map[string]string{
		"failure https://example.com/1":   "failure https://example.com/1",
		"cancelled https://example.com/1": "cancelled https://example.com/1",
		"":                                "no result after 30 minutes",
	} {
		p := updated(t, result)
		before := p.server("rev-parse", "main")
		p.want(outcome{false, says}, "publish-update.sh")
		calls := p.calls()
		if p.server("rev-parse", "main") != before || strings.Contains(strings.Join(calls, "\n"), "--ref main") {
			t.Errorf("%q: main changed, or its pipeline started: %q", result, calls)
		}
		if waits := strings.Count(strings.Join(calls, "\n"), "sleep 20"); (waits == 90) != (result == "") {
			t.Errorf("%q: it waited %d times", result, waits)
		}
	}
}

// Someone can push to main while the update is being tested. Their change must stay.
func TestPublishUpdateAfterMainChanged(t *testing.T) {
	p := updated(t, "success https://example.com/1")
	p.fake(map[string]string{"sleep": `cd ../server && git update-ref refs/heads/main "$(git -c user.name=x -c user.email=x commit-tree -p main -m theirs 'main^{tree}')"`})
	p.want(outcome{false, "rejected"}, "publish-update.sh")
	if got := p.server("log", "-1", "--format=%s", "main"); got != "theirs" {
		t.Errorf("the last commit on main is %q, want theirs", got)
	}
	if calls := p.calls(); strings.Contains(strings.Join(calls, "\n"), "--ref main") {
		t.Errorf("it released anyway: %q", calls)
	}

	// The next run starts with a branch that's already there.
	p.fake(map[string]string{"sleep": ""})
	p.git("fetch", "--quiet", "origin")
	p.git("reset", "--quiet", "--hard", "origin/main")
	p.write("work/CHANGELOG.md", changelog+"- Another update.\n")
	p.want(outcome{ok: true}, "publish-update.sh")
	if got := p.server("log", "-1", "--format=%s", "main"); got != "Update what the agent is built with" {
		t.Errorf("the last commit on main is %q, want the update", got)
	}
}

func TestPublishUpdateFails(t *testing.T) {
	// The calls are starting the pipeline, waiting, and asking for the result.
	for call := 1; call <= 3; call++ {
		p := updated(t, "success https://example.com/1")
		p.env = append(p.env, fmt.Sprint("FAIL_AT=", call))
		if out, ok := p.run("publish-update.sh"); ok || len(p.calls()) != call {
			t.Errorf("call %d failed, but the script succeeded = %v and called %q. It printed:\n%s", call, ok, p.calls(), out)
		}
		if got := p.server("log", "-1", "--format=%s", "main"); got != "second" {
			t.Errorf("call %d failed, and the last commit on main is %q, want second", call, got)
		}
	}
}

// Once main has the update, only this script releases it.
func TestPublishUpdateTriesToReleaseAgain(t *testing.T) {
	const start = "gh workflow run pipeline.yml --ref main"
	for name, tt := range map[string]struct {
		failures int
		waits    []string // After each failure.
		outcome
	}{
		"one failure": {1, []string{"sleep 10"}, outcome{ok: true}},
		"six":         {6, []string{"sleep 10", "sleep 30", "sleep 60", "sleep 120", "sleep 300", "sleep 600"}, outcome{ok: true}},
		"always":      {9, []string{"sleep 10", "sleep 30", "sleep 60", "sleep 120", "sleep 300", "sleep 600", "sleep 0"}, outcome{false, "its release didn't start"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := updated(t, "success https://example.com/1")
			p.fake(map[string]string{"gh": fmt.Sprintf(`case "$*" in *"--ref main") [ "$(grep -c -e "--ref main" "$PLACE/calls")" -gt %d ];;
"run list "*) echo "success https://example.com/1";; esac`, tt.failures)})
			p.want(tt.outcome, "publish-update.sh")
			var want []string
			for _, wait := range tt.waits {
				want = append(want, start, wait)
			}
			if tt.ok {
				want = append(want, start)
			}
			equal(t, "calls after the update passed", p.calls()[3:], want)
			if got := p.server("log", "-1", "--format=%s", "main"); got != "Update what the agent is built with" {
				t.Errorf("the last commit on main is %q, want the update", got)
			}
		})
	}
}
