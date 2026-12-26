package docs

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Whoever runs the commands in CONTRIBUTING.md must get the same result as the pipeline, so they have to be the same.
func TestContributingHasTheChecksOfThePipeline(t *testing.T) {
	read := func(file string) string {
		t.Helper()
		data, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	_, block, _ := strings.Cut(read("CONTRIBUTING.md"), "```bash\n")
	block, rest, ok := strings.Cut(block, "```\n")
	if !ok || strings.Contains(rest, "```") {
		t.Fatal("CONTRIBUTING.md must have one block of commands")
	}
	pipeline := read(".github/workflows/pipeline.yml")
	tests, _, ok := strings.Cut(pipeline, "\n  fuzz:\n")
	if !ok {
		t.Fatal("the pipeline has no fuzz job after the tests")
	}

	commands := strings.Split(strings.TrimSpace(block), "\n")
	for _, command := range commands {
		// gofmt is part of a longer script there.
		if !strings.Contains(tests, "run: "+command+"\n") && !strings.Contains(tests, "$("+command+")\n") {
			t.Errorf("the pipeline doesn't run %q", command)
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^        run: (.+)$`).FindAllStringSubmatch(tests, -1) {
		// Whether a library has a known vulnerability doesn't depend on the change.
		if command := m[1]; command != "|" && command != ".github/scripts/check-vulnerabilities.sh" && !strings.Contains(block, command+"\n") {
			t.Errorf("CONTRIBUTING.md doesn't have %q, which the pipeline runs", command)
		}
	}
}
