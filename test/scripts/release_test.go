package scripts

import (
	"os"
	"slices"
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
	return append([]string{version, "agent-" + version + ".tgz", "image.tar"}, images...)
}

// releasable returns a place where last is the last release.
func releasable(t *testing.T, last string) *place {
	t.Helper()
	p := history(t)
	p.env = append(p.env, "GITHUB_REPOSITORY=busybody-dev/agent", "GITHUB_SHA=abc", "GITHUB_OUTPUT="+p.dir+"/output")
	p.fake(map[string]string{
		"gh":     `case "$*" in "release list"*) echo "` + last + `";; "release create"*) cp notes.md "$PLACE/published";; esac`,
		"docker": `case "$*" in *imagetools\ inspect\ ` + charts + `*) echo sha256:4567;; *imagetools\ inspect*) echo ` + digest + `;; esac`,
		"helm":   `case "$*" in show*) ` + showChart(digest) + `;; esac`,
		"cosign": "", "syft": "", "skopeo": "",
	})
	return p
}

// showChart prints a chart that installs the image with this digest.
func showChart(digest string) string {
	return `printf 'annotations:\n  a: b\n  imageDigest: ` + digest + `\nappVersion: 9\n'`
}

func releaseCalls(version string) []string {
	const signed = repo + "@" + digest
	const identity = " --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main" +
		" --certificate-oidc-issuer https://token.actions.githubusercontent.com "
	return []string{
		`gh release list --limit 1 --json tagName --jq .[0].tagName // ""`,
		"helm show chart agent-" + version + ".tgz",
		"skopeo copy --all --preserve-digests --retry-times 3 oci-archive:image.tar docker://" + repo + ":" + version,
		"docker buildx imagetools inspect " + repo + ":" + version + " --format {{.Manifest.Digest}}",
		"syft scan docker:agent:amd64 --output spdx-json=sbom-amd64.json",
		"syft scan docker:agent:arm64 --output spdx-json=sbom-arm64.json",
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
		"gh release create " + version + " --target abc --title " + version + " --notes-file notes.md --latest",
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
	for name, c := range map[string]struct {
		docker, helm, says string
		calls              int
	}{
		"the image has no digest":      {"", showChart(digest), "", 4},
		"the image has another digest": {"echo sha256:9", showChart(digest), "The chart installs " + digest + ", but the image is sha256:9.", 4},
		"the chart has no digest":      {"echo " + digest, showChart(`""`), "", 2},
	} {
		p.fake(map[string]string{"docker": c.docker, "helm": c.helm})
		p.want(outcome{false, c.says}, "release.sh", release("2026.1225.7")...)
		if got, want := p.calls(), releaseCalls("2026.1225.7")[:c.calls]; !slices.Equal(got, want) {
			t.Errorf("%s: it called %q, want %q", name, got, want)
		}
	}
	p.want(outcome{false, "usage"}, "release.sh")
	p.want(outcome{false, "usage"}, "release.sh", "2026.1225.7")
	p.want(outcome{false, "usage"}, "release.sh", "2026.1225.7", "agent-2026.1225.7.tgz")
	p.want(outcome{false, "usage"}, "release.sh", "2026.1225.7", "agent-2026.1225.7.tgz", "image.tar")
}

// The chart in the place is the real one, so that the script still finds what it has to change there.
func TestPackageChart(t *testing.T) {
	const file = "charts/agent/Chart.yaml"
	real, err := os.ReadFile("../../" + file)
	if err != nil {
		t.Fatal(err)
	}
	one, other := "sha256:"+strings.Repeat("0a", 32), "sha256:"+strings.Repeat("1b", 32)
	each(t, map[string]struct {
		index string
		outcome
	}{
		"one image":  {`{"manifests":[{"digest":"` + one + `"}]}`, outcome{ok: true}},
		"two images": {`{"manifests":[{"digest":"` + one + `"},{"digest":"` + other + `"}]}`, outcome{false, "must have the digest of one image"}},
		"no image":   {`{"manifests":[]}`, outcome{false, "must have the digest of one image"}},
		"no digest":  {`{"manifests":[{}]}`, outcome{false, "but it has: null"}},
		"not a hash": {`{"manifests":[{"digest":"sha256:0a/x"}]}`, outcome{false, "but it has: sha256:0a/x"}},
		"not JSON":   {`{`, outcome{ok: false}},
	}, func(t *testing.T, c struct {
		index string
		outcome
	}) {
		p := newPlace(t)
		p.fake(map[string]string{"helm": ""})
		if err := os.MkdirAll(p.dir+"/work/charts/agent", 0o755); err != nil {
			t.Fatal(err)
		}
		p.write("work/"+file, string(real))
		p.write("work/index.json", c.index)
		if out, ok := p.command("tar", "--create", "--file", "image.tar", "index.json"); !ok {
			t.Fatal(out)
		}
		p.want(c.outcome, "package-chart.sh", "2026.1225.7", "image.tar")
		var calls []string
		want := string(real)
		if c.ok {
			calls = []string{"helm package charts/agent --version 2026.1225.7 --app-version 2026.1225.7"}
			want = strings.Replace(want, `  imageDigest: ""`, "  imageDigest: "+one, 1)
			if want == string(real) {
				t.Error("the chart has no place for the digest")
			}
		}
		equal(t, "calls", p.calls(), calls)
		if got := p.read("work/" + file); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", file, got, want)
		}
	})
	p := newPlace(t)
	p.want(outcome{ok: false}, "package-chart.sh", "2026.1225.7", "none.tar")
	p.want(outcome{false, "usage"}, "package-chart.sh")
	p.want(outcome{false, "usage"}, "package-chart.sh", "2026.1225.7")
}

// published returns a place where the version is released, with these versions of the image and chart as the newest. The
// chart installs this image.
func published(t *testing.T, installs, latest, newest string) *place {
	t.Helper()
	p := newPlace(t)
	p.env = append(p.env, "GITHUB_REPOSITORY=busybody-dev/agent")
	p.fake(map[string]string{
		"docker": `case "$*" in *imagetools*) echo ` + digest + `;; *inspect*) echo ` + latest + `;; esac`,
		"helm":   `case "$*" in template*) echo '          image: "` + installs + `"';; show*) printf 'appVersion: 9\nversion: ` + newest + `\n';; esac`,
		"cosign": "",
	})
	return p
}

func TestCheckRelease(t *testing.T) {
	const version = "2026.1225.70000"
	const verify = "cosign verify --certificate-identity https://github.com/busybody-dev/agent/.github/workflows/pipeline.yml@refs/heads/main" +
		" --certificate-oidc-issuer https://token.actions.githubusercontent.com "
	const right = repo + ":" + version + "@" + digest
	calls := []string{
		verify + repo + ":" + version,
		verify + charts + "/agent:" + version,
		"docker buildx imagetools inspect " + repo + ":" + version + " --format {{.Manifest.Digest}}",
		"docker pull " + right,
		"helm template check oci://" + charts + "/agent --version " + version + " --set token=x,decoys[0].type=ssh,decoys[0].port=22",
		"docker pull " + repo + ":latest",
		`docker image inspect ` + repo + `:latest --format {{index .Config.Labels "org.opencontainers.image.version"}}`,
		"helm show chart oci://" + charts + "/agent",
	}
	each(t, map[string]struct {
		installs, latest, newest string
		outcome
	}{
		"right":                      {right, version, version, outcome{true, version + " is out"}},
		"a newer one came out":       {right, "2026.1225.100000", "2026.1226.1", outcome{true, version + " is out"}},
		"latest is older":            {right, "2026.1225.60000", version, outcome{false, "The latest image is 2026.1225.60000, which is older"}},
		"the newest chart is older":  {right, version, "2026.1224.235959", outcome{false, "The newest chart is 2026.1224.235959, which is older"}},
		"latest has no version":      {right, "", version, outcome{false, "The latest image is"}},
		"the chart installs another": {repo + ":" + version + "@sha256:9", version, version, outcome{false, "The chart doesn't install " + right}},
		"the chart has only the tag": {repo + ":" + version, version, version, outcome{false, "The chart doesn't install " + right}},
	}, func(t *testing.T, c struct {
		installs, latest, newest string
		outcome
	}) {
		p := published(t, c.installs, c.latest, c.newest)
		p.want(c.outcome, "check-release.sh", version)
		want := calls
		if c.installs != right {
			want = calls[:5]
		}
		equal(t, "calls", p.calls(), want)
	})
	failAtEveryCall(t, len(calls), func() *place { return published(t, right, version, version) }, func(*place, int) {}, "check-release.sh", version)
	published(t, right, version, version).want(outcome{false, "usage"}, "check-release.sh")
}
