package scripts

import (
	"os"
	"regexp"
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
	unchanged := func(p *place) {
		if p.read("work/Dockerfile") != strings.Replace(files, "%s", oldBase, 1) || p.read("work/CHANGELOG.md") != changelog {
			t.Error("it failed, but changed the files")
		}
	}
	// The calls are the list of Go versions, the new image, and the certificates of both.
	failAtEveryCall(t, 4, func() *place { return updatable(t, "1.27.10", "ccc") }, unchanged, "update-base.sh")

	p := updatable(t, "1.27.10", "ccc")
	p.fake(map[string]string{"curl": "echo '[]'"})
	p.want(outcome{ok: false}, "update-base.sh")
	unchanged(p)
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
	if got := p.server("log", "-1", "--format=%an: %s", "main"); got != "github-actions[bot]: Update the base image" {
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
	if got := p.server("log", "-1", "--format=%s", "main"); got != "Update the base image" {
		t.Errorf("the last commit on main is %q, want the update", got)
	}
}

func TestPublishUpdateFails(t *testing.T) {
	failAtEveryCall(t, 3, func() *place { return updated(t, "success https://example.com/1") }, func(p *place) {
		if p.server("log", "-1", "--format=%s", "main") != "second" {
			t.Error("main changed")
		}
	}, "publish-update.sh")
}
