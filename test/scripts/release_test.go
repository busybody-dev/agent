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
	repo        = "ghcr.io/busybody-dev/agent"
	digest      = "sha256:0123"
	charts      = "ghcr.io/busybody-dev/charts"
	signedChart = charts + "/agent@sha256:4567"
)

// images is what the pipeline releases: one image for each kind of processor.
var images = []string{"agent:amd64", "agent:arm64"}

func release(version string) []string {
	return append([]string{version, "agent-" + version + ".tgz"}, images...)
}

// releasable returns a place where last is the last release.
func releasable(t *testing.T, last string) *place {
	t.Helper()
	p := history(t)
	p.env = append(p.env, "GITHUB_REPOSITORY=busybody-dev/agent", "GITHUB_SHA=abc", "GITHUB_OUTPUT="+p.dir+"/output")
	p.fake(map[string]string{
		"gh": `case "$*" in "release list"*) echo "` + last + `";; "release create"*) cp notes.md "$PLACE/published";; esac`,
		"docker": `case "$*" in *imagetools\ inspect\ ` + charts + `*) echo sha256:4567;; *imagetools\ inspect*) echo ` + digest + `;;
*inspect*:amd64*) echo other@sha256:9; echo ` + repo + `@sha256:a;; *inspect*:arm64*) echo ` + repo + `@sha256:b;; esac`,
		"cosign": "", "syft": "", "helm": "",
	})
	return p
}

func releaseCalls(version string) []string {
	const signed = repo + "@" + digest
	const identity = " --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main" +
		" --certificate-oidc-issuer https://token.actions.githubusercontent.com "
	return []string{
		`gh release list --exclude-drafts --limit 1 --json tagName --jq .[0].tagName // ""`,
		"syft scan docker:agent:amd64 --output spdx-json=sbom-amd64.json",
		"docker tag agent:amd64 " + repo + ":" + version,
		"docker push " + repo + ":" + version,
		"docker image inspect agent:amd64 --format {{range .RepoDigests}}{{println .}}{{end}}",
		"syft scan docker:agent:arm64 --output spdx-json=sbom-arm64.json",
		"docker tag agent:arm64 " + repo + ":" + version,
		"docker push " + repo + ":" + version,
		"docker image inspect agent:arm64 --format {{range .RepoDigests}}{{println .}}{{end}}",
		"docker buildx imagetools create --tag " + repo + ":" + version + " " + repo + "@sha256:a " + repo + "@sha256:b",
		"docker buildx imagetools inspect " + repo + ":" + version + " --format {{.Manifest.Digest}}",
		"cosign sign --yes " + signed,
		"cosign attest --yes --type spdxjson --predicate sbom-amd64.json " + signed,
		"cosign attest --yes --type spdxjson --predicate sbom-arm64.json " + signed,
		"cosign verify" + identity + signed,
		"cosign verify-attestation" + identity + "--type spdxjson " + signed,
		"helm push agent-" + version + ".tgz oci://" + charts,
		"docker buildx imagetools inspect " + charts + "/agent:" + version + " --format {{.Manifest.Digest}}",
		"cosign sign --yes " + signedChart,
		"cosign verify" + identity + signedChart,
		"docker buildx imagetools create --tag " + repo + ":latest " + signed,
		"gh release create " + version + " sbom-amd64.json sbom-arm64.json --target abc --title " + version + " --notes-file notes.md --latest",
	}
}

func TestRelease(t *testing.T) {
	image := func(version string) string {
		return "\n\n**Image:** `" + repo + ":" + version + "`\n\n`" + digest + "`\n" +
			"\n**Helm chart:** `oci://" + charts + "/agent`, version `" + version + "`\n\n`sha256:4567`\n"
	}
	p := releasable(t, "2026.1224.5")
	p.want(outcome{ok: true}, "release.sh", release("2026.1225.7")...)
	equal(t, "calls", p.calls(), releaseCalls("2026.1225.7"))
	if got, want := p.read("published"), second+image("2026.1225.7"); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}

	if got := p.read("output"); got != "released=true\n" {
		t.Errorf("output = %q", got)
	}

	// The very first release has everything.
	p = releasable(t, "")
	p.want(outcome{ok: true}, "release.sh", release("2026.1225.7")...)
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
		p.want(c.outcome, "release.sh", release(c.version)...)
		want := releaseCalls(c.version)
		if c.says != "" {
			want = want[:1]
		}
		equal(t, "calls", p.calls(), want)
		// The pipeline checks the release only if there is one.
		if released := p.read("output") != ""; released != (c.says == "") {
			t.Errorf("released = %v", released)
		}
	})
	// A newer release that was faster already has this change too.
	p := releasable(t, "2026.1225.30")
	p.git("tag", "2026.1225.30")
	p.git("checkout", "--quiet", "HEAD~1")
	p.want(outcome{true, "nothing to release"}, "release.sh", release("2026.1225.29")...)
}

// Whatever goes wrong, the release stops there. So "latest" never moves to an image that isn't signed.
func TestReleaseFails(t *testing.T) {
	failAtEveryCall(t, len(releaseCalls("")), func() *place { return releasable(t, "2026.1224.5") }, func(*place, int) {},
		"release.sh", release("2026.1225.7")...)

	p := releasable(t, "2026.1224.5")
	for _, answer := range []string{"echo other@sha256:9", `case "$*" in *imagetools*) ;; *) echo ` + repo + `@sha256:a;; esac`} {
		p.fake(map[string]string{"docker": answer})
		p.want(outcome{ok: false}, "release.sh", release("2026.1225.7")...)
		if calls := p.calls(); strings.Contains(strings.Join(calls, "\n"), "cosign") {
			t.Errorf("it signed an image without a digest: %q", calls)
		}
	}
	p.want(outcome{false, "usage"}, "release.sh")
	p.want(outcome{false, "usage"}, "release.sh", "2026.1225.7")
	p.want(outcome{false, "usage"}, "release.sh", "2026.1225.7", "agent-2026.1225.7.tgz")
}

// published returns a place where the version is released, with these versions of the image and chart as the newest.
func published(t *testing.T, version, latest, newest string) *place {
	t.Helper()
	p := newPlace(t)
	p.env = append(p.env, "GITHUB_REPOSITORY=busybody-dev/agent")
	p.fake(map[string]string{
		"docker": `case "$*" in *inspect*) echo ` + latest + `;; esac`,
		"helm":   `case "$*" in template*) echo '          image: "` + repo + `:` + version + `"';; show*) printf 'appVersion: 9\nversion: ` + newest + `\n';; esac`,
		"cosign": "",
		"curl":   `echo '{"spdxVersion":"SPDX-2.3"}'`,
	})
	return p
}

func TestCheckRelease(t *testing.T) {
	const version = "2026.1225.70000"
	const verify = "cosign verify --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main" +
		" --certificate-oidc-issuer https://token.actions.githubusercontent.com "
	const sbom = "curl --fail --silent --show-error --location --retry 5 https://github.com/busybody-dev/agent/releases/download/" + version + "/sbom-"
	calls := []string{
		verify + repo + ":" + version,
		verify + charts + "/agent:" + version,
		"docker pull " + repo + ":" + version,
		"helm template check oci://" + charts + "/agent --version " + version + " --set token=x,decoys[0].type=ssh,decoys[0].port=22",
		sbom + "amd64.json",
		sbom + "arm64.json",
		"docker pull " + repo + ":latest",
		`docker image inspect ` + repo + `:latest --format {{index .Config.Labels "org.opencontainers.image.version"}}`,
		"helm show chart oci://" + charts + "/agent",
	}
	each(t, map[string]struct {
		installs, latest, newest string
		outcome
	}{
		"right":                      {version, version, version, outcome{true, version + " is out"}},
		"a newer one came out":       {version, "2026.1225.100000", "2026.1226.1", outcome{true, version + " is out"}},
		"latest is older":            {version, "2026.1225.60000", version, outcome{false, "The latest image is 2026.1225.60000, which is older"}},
		"the newest chart is older":  {version, version, "2026.1224.235959", outcome{false, "The newest chart is 2026.1224.235959, which is older"}},
		"latest has no version":      {version, "", version, outcome{false, "The latest image is"}},
		"the chart installs another": {version + "1", version, version, outcome{false, "The chart doesn't install " + repo + ":" + version}},
	}, func(t *testing.T, c struct {
		installs, latest, newest string
		outcome
	}) {
		p := published(t, c.installs, c.latest, c.newest)
		p.want(c.outcome, "check-release.sh", version)
		want := calls
		if c.installs != version {
			want = calls[:4]
		}
		equal(t, "calls", p.calls(), want)
	})
	failAtEveryCall(t, len(calls), func() *place { return published(t, version, version, version) }, func(*place, int) {}, "check-release.sh", version)
	published(t, version, version, version).want(outcome{false, "usage"}, "check-release.sh")

	p := published(t, version, version, version)
	p.fake(map[string]string{"curl": `case "$*" in *arm64*) echo '<html>';; *) echo '{"spdxVersion":"SPDX-2.3"}';; esac`})
	p.want(outcome{false, "sbom-arm64.json on the release page isn't an SBOM"}, "check-release.sh", version)
}
