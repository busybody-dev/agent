package scripts

import (
	"strings"
	"testing"
)

const changelog = `# Changelog

What changed.

## 2026-11-25

- The second change. See the [README](README.md) and
  [the docs](docs/configuration.md#mode), or [Docker](https://docs.docker.com).
- A third.

## 2026-11-24

- The first change.
`

// history makes a repo with a release, 2026.1224.5, and a change after it.
func history(t *testing.T) *place {
	t.Helper()
	p := newPlace(t)
	p.git("init", "--quiet", "--initial-branch", "main")
	p.git("config", "user.name", "test")
	p.git("config", "user.email", "test@example.com")
	_, first, _ := strings.Cut(changelog, "## 2026-11-24")
	p.write("work/CHANGELOG.md", "# Changelog\n\nWhat changed.\n\n## 2026-11-24"+first)
	p.git("add", "CHANGELOG.md")
	p.git("commit", "--quiet", "--message", "first")
	p.git("tag", "2026.1224.5")
	p.write("work/CHANGELOG.md", changelog)
	p.git("commit", "--quiet", "--all", "--message", "second")
	return p
}

const (
	second = "- The second change. See the [README](https://github.com/busybody-dev/agent/blob/main/README.md) and " +
		"[the docs](https://github.com/busybody-dev/agent/blob/main/docs/configuration.md#mode), or [Docker](https://docs.docker.com).\n- A third."
	first = "- The first change."
)

func TestReleaseNotes(t *testing.T) {
	p := history(t)
	for since, want := range map[string]string{
		"2026.1224.5": second,
		"":            "## 2026-11-25\n\n" + second + "\n\n## 2026-11-24\n\n" + first,
		"HEAD":        "Nothing changed for the people who run the agent.",
	} {
		if got := p.want(outcome{ok: true}, "release-notes.sh", since); got != want {
			t.Errorf("notes since %q:\n%s\nwant:\n%s", since, got, want)
		}
	}
	p.want(outcome{false, "nope"}, "release-notes.sh", "nope")
}

const (
	repo   = "ghcr.io/busybody-dev/agent"
	digest = "sha256:0123"
)

// releasable returns a place where last is the last release.
func releasable(t *testing.T, last string) *place {
	t.Helper()
	p := history(t)
	p.env = append(p.env, "GITHUB_REPOSITORY=busybody-dev/agent", "GITHUB_SHA=abc")
	p.fake(map[string]string{
		"gh":     `case "$*" in "release list"*) echo "` + last + `";; "release create"*) cp notes.md "$PLACE/published";; esac`,
		"docker": `case "$*" in *inspect*) echo other@sha256:9; echo ` + repo + "@" + digest + `;; esac`,
		"cosign": "", "syft": "",
	})
	return p
}

func releaseCalls(version string) []string {
	const signed = repo + "@" + digest
	const identity = " --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main" +
		" --certificate-oidc-issuer https://token.actions.githubusercontent.com "
	return []string{
		`gh release list --limit 1 --json tagName --jq .[0].tagName // ""`,
		"syft scan docker:agent:tested --output spdx-json=sbom.json",
		"docker tag agent:tested " + repo + ":" + version,
		"docker push " + repo + ":" + version,
		"docker image inspect " + repo + ":" + version + " --format {{range .RepoDigests}}{{println .}}{{end}}",
		"cosign sign --yes " + signed,
		"cosign attest --yes --type spdxjson --predicate sbom.json " + signed,
		"cosign verify" + identity + signed,
		"cosign verify-attestation" + identity + "--type spdxjson " + signed,
		"docker tag agent:tested " + repo + ":latest",
		"docker push " + repo + ":latest",
		"gh release create " + version + " --target abc --title " + version + " --notes-file notes.md --latest",
	}
}

func TestRelease(t *testing.T) {
	image := func(version string) string {
		return "\n\n**Image:** `" + repo + ":" + version + "`\n\n`" + digest + "`\n"
	}
	p := releasable(t, "2026.1224.5")
	p.want(outcome{ok: true}, "release.sh", "agent:tested", "2026.1225.7")
	equal(t, "calls", p.calls(), releaseCalls("2026.1225.7"))
	if got, want := p.read("published"), second+image("2026.1225.7"); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}

	// The very first release has everything.
	p = releasable(t, "")
	p.want(outcome{ok: true}, "release.sh", "agent:tested", "2026.1225.7")
	equal(t, "calls", p.calls(), releaseCalls("2026.1225.7"))
	if got := p.read("published"); !strings.Contains(got, first+image("2026.1225.7")) || !strings.Contains(got, second) {
		t.Errorf("notes:\n%s", got)
	}
}

func TestNothingToRelease(t *testing.T) {
	each(t, map[string]struct {
		version string
		tag     string // The commit of the last release, 2026.1225.30.
		outcome
	}{
		"same commit":                      {"2026.1225.31", "HEAD", outcome{true, "2026.1225.30 already has this change"}},
		"same version":                     {"2026.1225.30", "HEAD~1", outcome{false, "isn't newer"}},
		"older, but later in a dictionary": {"2026.1225.4", "HEAD~1", outcome{false, "isn't newer"}},
		"older by a day":                   {"2026.1224.235959", "HEAD~1", outcome{false, "isn't newer"}},
		"older by a year":                  {"2025.1231.235959", "HEAD~1", outcome{false, "isn't newer"}},
		"January after December":           {"2027.101.0", "HEAD~1", outcome{ok: true}},
	}, func(t *testing.T, c struct {
		version string
		tag     string
		outcome
	}) {
		p := releasable(t, "2026.1225.30")
		p.git("tag", "2026.1225.30", c.tag)
		p.want(c.outcome, "release.sh", "agent:tested", c.version)
		want := releaseCalls(c.version)
		if c.says != "" {
			want = want[:1]
		}
		equal(t, "calls", p.calls(), want)
	})
	// A newer release that was faster already has this change too.
	p := releasable(t, "2026.1225.30")
	p.git("tag", "2026.1225.30")
	p.git("checkout", "--quiet", "HEAD~1")
	p.want(outcome{true, "nothing to release"}, "release.sh", "agent:tested", "2026.1225.29")
}

// Whatever goes wrong, the release stops there. So "latest" never moves to an image that isn't signed.
func TestReleaseFails(t *testing.T) {
	failAtEveryCall(t, len(releaseCalls("")), func() *place { return releasable(t, "2026.1224.5") }, func(*place) {},
		"release.sh", "agent:tested", "2026.1225.7")

	p := releasable(t, "2026.1224.5")
	p.fake(map[string]string{"docker": "echo other@sha256:9"})
	p.want(outcome{ok: false}, "release.sh", "agent:tested", "2026.1225.7")
	if calls := p.calls(); strings.Contains(strings.Join(calls, "\n"), "cosign") {
		t.Errorf("it signed an image without a digest: %q", calls)
	}
	p.want(outcome{false, "usage"}, "release.sh")
	p.want(outcome{false, "usage"}, "release.sh", "agent:tested")
}
