package docs

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../../"

// form is an issue form. It has only what our forms use, so a misspelled field fails the test.
type form struct {
	Name, Description string
	Labels            []string
	Body              []struct {
		Type, ID   string
		Attributes struct {
			Label, Description, Placeholder, Value, Render string
			Options                                        []yaml.Node
		}
		Validations struct{ Required bool }
	}
}

// GitHub doesn't offer a form that has a mistake in it, and doesn't tell us. Without the forms, nobody can report a bug.
func TestIssueForms(t *testing.T) {
	files, err := filepath.Glob(root + ".github/ISSUE_TEMPLATE/*.yml")
	if err != nil || len(files) != 3 {
		t.Fatalf("found %v, err = %v; want the two forms and config.yml", files, err)
	}
	for _, file := range files {
		if filepath.Base(file) == "config.yml" {
			var config struct {
				Blank *bool `yaml:"blank_issues_enabled"`
			}
			decodeFile(t, file, &config)
			if config.Blank == nil || *config.Blank {
				t.Error("config.yml must turn off blank issues, because those don't warn about tokens and captured data")
			}
			continue
		}
		var f form
		decodeFile(t, file, &f)
		if f.Name == "" || f.Description == "" || len(f.Labels) == 0 {
			t.Errorf("%s needs a name, a description and a label", file)
		}
		if len(f.Body) == 0 || !strings.Contains(f.Body[0].Attributes.Value, "leave out your") {
			t.Fatalf("%s must start by saying what to leave out", file)
		}
		var ids, labels []string
		for _, field := range f.Body {
			a := field.Attributes
			switch field.Type {
			case "markdown":
				if a.Value == "" {
					t.Errorf("%s has an empty text", file)
				}
				continue
			case "input", "textarea":
			case "dropdown", "checkboxes":
				if len(a.Options) == 0 {
					t.Errorf("%s: %s has no options", file, field.ID)
				}
			default:
				t.Errorf("%s has a field of the unknown type %q", file, field.Type)
			}
			if !regexp.MustCompile(`^[\w-]+$`).MatchString(field.ID) || slices.Contains(ids, field.ID) {
				t.Errorf("%s: the id %q is wrong or used twice", file, field.ID)
			}
			if a.Label == "" || slices.Contains(labels, a.Label) {
				t.Errorf("%s: the label %q is empty or used twice", file, a.Label)
			}
			ids, labels = append(ids, field.ID), append(labels, a.Label)
		}
	}
}

func TestBugFormHasEveryWayToRunTheAgent(t *testing.T) {
	var ways []string
	for _, m := range regexp.MustCompile(`(?m)^## (.+)$`).FindAllStringSubmatch(readFile(t, "docs/install.md"), -1) {
		if m[1] == "Sizing" { // The ways to run it come before this.
			break
		}
		ways = append(ways, m[1])
	}
	var f form
	decodeFile(t, root+".github/ISSUE_TEMPLATE/bug.yml", &f)
	for _, field := range f.Body {
		if field.ID != "run" {
			continue
		}
		var options []string
		for _, option := range field.Attributes.Options {
			options = append(options, option.Value)
		}
		if want := append(ways, "Another way"); !slices.Equal(options, want) {
			t.Errorf("bug.yml has %q; want %q, as in docs/install.md", options, want)
		}
		return
	}
	t.Error("bug.yml doesn't ask how the agent is run")
}

// The templates are shown outside the repo's folders, so their links are complete ones that nothing else checks.
func TestTemplateLinks(t *testing.T) {
	files, _ := filepath.Glob(root + ".github/ISSUE_TEMPLATE/*.yml")
	links := 0
	for _, file := range append(files, root+".github/pull_request_template.md") {
		text := readFile(t, strings.TrimPrefix(file, root))
		for _, m := range regexp.MustCompile(`github\.com/busybody-dev/agent/blob/main/([^)#\s]+)#?([\w-]*)`).FindAllStringSubmatch(text, -1) {
			links++
			var anchors []string
			for _, h := range regexp.MustCompile(`(?m)^#+ (.+)$`).FindAllStringSubmatch(readFile(t, m[1]), -1) {
				anchors = append(anchors, strings.ReplaceAll(strings.ToLower(h[1]), " ", "-"))
			}
			if m[2] != "" && !slices.Contains(anchors, m[2]) {
				t.Errorf("%s links to %s#%s, which doesn't exist", file, m[1], m[2])
			}
		}
	}
	if links == 0 {
		t.Error("found no links")
	}
}

func readFile(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(root + file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func decodeFile(t *testing.T, file string, into any) {
	t.Helper()
	decoder := yaml.NewDecoder(bytes.NewBufferString(readFile(t, strings.TrimPrefix(file, root))))
	decoder.KnownFields(true)
	if err := decoder.Decode(into); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}
