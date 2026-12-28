package scripts

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	p := newPlace(t)
	for seconds, want := range map[int64]string{
		1799141445: "2027.105.93045",   // 5 January 2027 at 09:30:45, the example in CLAUDE.md.
		1798761600: "2027.101.0",       // Midnight.
		1798763415: "2027.101.3015",    // Just after midnight.
		1798761609: "2027.101.9",       // 9 isn't an octal number.
		1798847999: "2027.101.235959",  // The last second of a day.
		1798761599: "2026.1231.235959", // The last second of a year.
		1790812800: "2026.1001.0",      // The first day of October.
	} {
		if got := p.want(outcome{ok: true}, "version.sh", fmt.Sprint(seconds)); got != want {
			t.Errorf("version at %d = %s, want %s", seconds, got, want)
		}
	}
	p.env = append(p.env, "TZ=Asia/Tokyo") // Tomorrow already, but versions are in UTC.
	if got := p.want(outcome{ok: true}, "version.sh", "1798847999"); got != "2027.101.235959" {
		t.Errorf("version in another time zone = %s", got)
	}
	if got := p.want(outcome{ok: true}, "version.sh"); !regexp.MustCompile(`^20\d\d\.[1-9]\d{2,3}\.(0|[1-9]\d{0,5})$`).MatchString(got) {
		t.Errorf("version now = %s", got)
	}
}

func TestCheckCoverage(t *testing.T) {
	each(t, map[string]struct {
		files []string
		outcome
	}{
		"all ran":            {[]string{"mode: atomic\na.go:1.1,2.2 1 1\na.go:3.1,4.2 2 9\n"}, outcome{true, "Coverage is 100%."}},
		"one missed":         {[]string{"mode: atomic\na.go:1.1,2.2 1 1\na.go:3.1,4.2 2 0\n"}, outcome{false, "  a.go:3.1,4.2"}},
		"nothing to run":     {[]string{"mode: atomic\na.go:1.1,2.2 0 0\n"}, outcome{true, "100%"}},
		"ran in the other":   {[]string{"mode: atomic\na.go:1.1,2.2 1 0\n", "mode: atomic\na.go:1.1,2.2 1 1\n"}, outcome{true, "100%"}},
		"ran in the first":   {[]string{"mode: atomic\na.go:1.1,2.2 1 1\n", "mode: atomic\na.go:1.1,2.2 1 0\n"}, outcome{true, "100%"}},
		"missed in both":     {[]string{"mode: atomic\na.go:1.1,2.2 1 0\n", "mode: atomic\na.go:1.1,2.2 1 0\n"}, outcome{false, "a.go:1.1,2.2"}},
		"only in the second": {[]string{"mode: atomic\na.go:1.1,2.2 1 1\n", "mode: atomic\nb.go:1.1,2.2 1 0\n"}, outcome{false, "b.go:1.1,2.2"}},
		"not a profile":      {[]string{"hello\n"}, outcome{false, "0.out is not a Go coverage profile"}},
		"empty":              {[]string{""}, outcome{false, "is not a Go coverage profile"}},
		"no files":           {nil, outcome{false, "usage"}},
	}, func(t *testing.T, c struct {
		files []string
		outcome
	}) {
		p := newPlace(t)
		var names []string
		for i, content := range c.files {
			names = append(names, fmt.Sprint(i, ".out"))
			p.write("work/"+names[i], content)
		}
		p.want(c.outcome, "check-coverage.sh", names...)
	})
	newPlace(t).want(outcome{false, "missing.out"}, "check-coverage.sh", "missing.out")
}

func TestCheckCodeQL(t *testing.T) {
	const clean = `{"runs":[{"results":[]}]}`
	const bad = `{"runs":[{"results":[{"ruleId":"go/bad","message":{"text":"This is bad"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":3}}}]}]}]}`
	each(t, map[string]struct {
		files map[string]string
		outcome
	}{
		"clean":       {map[string]string{"go.sarif": clean, "actions.sarif": clean}, outcome{true, "CodeQL found no problems."}},
		"a problem":   {map[string]string{"go.sarif": clean, "actions.sarif": bad}, outcome{false, "a.go:3: This is bad (go/bad)"}},
		"no results":  {map[string]string{"other.txt": clean}, outcome{false, "CodeQL left no results"}},
		"broken file": {map[string]string{"go.sarif": "{"}, outcome{false, ""}},
		"no runs":     {map[string]string{"go.sarif": "{}"}, outcome{false, ""}},
	}, func(t *testing.T, c struct {
		files map[string]string
		outcome
	}) {
		p := newPlace(t)
		for name, content := range c.files {
			p.write("work/"+name, content)
		}
		p.want(c.outcome, "check-codeql.sh", ".")
	})
	newPlace(t).want(outcome{false, "usage"}, "check-codeql.sh")
}

func TestFuzz(t *testing.T) {
	const list = `printf '%s\n' '{"Action":"output","Package":"x/a","Output":"FuzzOne\n"}
{"Action":"output","Package":"x/a","Output":"ok  \tx/a\t0.1s\n"}
{"Action":"pass","Package":"x/a"}
{"Action":"output","Package":"x/b","Output":"FuzzTwo\n"}'`
	runs := []string{"go test -list ^Fuzz -json ./...", "go test -run ^$ -fuzz ^FuzzOne$ -fuzztime 5s x/a", "go test -run ^$ -fuzz ^FuzzTwo$ -fuzztime 5s x/b"}

	p := newPlace(t)
	p.fake(map[string]string{"go": `case "$*" in *-list*) ` + list + `;; esac`})
	p.want(outcome{true, "--- FuzzTwo in x/b"}, "fuzz.sh", "5s")
	equal(t, "calls", p.calls(), runs)

	// One that fails must not hide the others, and its input must be in the log.
	p = newPlace(t)
	p.git("init", "--quiet")
	p.fake(map[string]string{"go": `case "$*" in *-list*) ` + list + `;; "list "*) echo "$PLACE/work/a";;
*FuzzOne*) mkdir -p a/testdata/fuzz/FuzzOne; echo "the bad input" >a/testdata/fuzz/FuzzOne/123; exit 1;; esac`})
	out := p.want(outcome{false, "commit this input as a/testdata/fuzz/FuzzOne/123"}, "fuzz.sh", "5s")
	if !strings.Contains(out, "the bad input") {
		t.Errorf("the input isn't in the log:\n%s", out)
	}
	equal(t, "calls", p.calls(), []string{runs[0], runs[1], "go list -f {{.Dir}} x/a", runs[2]})

	p = newPlace(t)
	p.fake(map[string]string{"go": `echo '{"Action":"pass"}'`})
	p.want(outcome{false, "Found no fuzz tests"}, "fuzz.sh", "5s")
	p.fake(map[string]string{"go": "exit 1"})
	p.want(outcome{false, "Found no fuzz tests"}, "fuzz.sh", "5s")
	p.want(outcome{false, "give the time"}, "fuzz.sh")
}

func TestWithNetRaw(t *testing.T) {
	p := newPlace(t)
	p.fake(map[string]string{"sudo": "exit 3"})
	p.want(outcome{ok: false}, "with-net-raw.sh", "some.test", "-test.v", "a b")
	call := strings.Join(p.calls(), "\n")
	if want := fmt.Sprintf("sudo setpriv --reuid=%d --regid=%d --init-groups --bounding-set=-all,+net_raw --inh-caps=-all,+net_raw "+
		"--ambient-caps=-all,+net_raw -- env ", os.Getuid(), os.Getgid()); !strings.HasPrefix(call, want) {
		t.Errorf("got the call %q, want it to start with %q", call, want)
	}
	if want := " some.test -test.v a b"; !strings.HasSuffix(call, want) {
		t.Errorf("got the call %q, want it to end with %q", call, want)
	}
}

// Not every sudo can keep the environment. Without it, the tests don't know what to expect, and go has no home.
func TestWithNetRawKeepsTheEnvironment(t *testing.T) {
	p := newPlace(t)
	p.fake(map[string]string{
		"sudo":      `while [ "$1" != -- ]; do shift; done; shift; exec env -i PATH="$PATH" "$@"`,
		"some.test": `printf '<%s>' "$NET_RAW" "$SETTING" "$EMPTY" "${EMPTY-unset}" "$@"`,
	})
	p.env = append(p.env, "NET_RAW=yes", "SETTING=a  b=$HOME\n'c' \"d\"", "EMPTY=")
	p.want(outcome{true, "<yes><a  b=$HOME\n'c' \"d\"><><><-test.v><a b>"}, "with-net-raw.sh", "some.test", "-test.v", "a b")
}
