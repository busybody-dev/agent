package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"syscall"

	"go.yaml.in/yaml/v3"
)

const settingNames = "token, hub, name, address, tags, mode and decoys"

// Values are never quoted in messages, and names only when they can't be a token, because a mistake in the
// file can put the token anywhere.
var (
	safeName  = regexp.MustCompile(`^[a-z-]{1,20}$`)
	errorLine = regexp.MustCompile(`line (\d+)`)
)

// readProblem explains why the file couldn't be read.
func readProblem(err error) string {
	if errors.Is(err, syscall.EISDIR) {
		return "this is a folder, not a file. Docker creates one when the file it should mount doesn't exist"
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return "can't read this file: " + err.Error()
}

// parseFile reads the settings from a YAML file. It works on the parsed nodes, not on decoded values, so
// that text such as "no" stays as written and every problem can name its line.
func (c *checker) parseFile(path string, data []byte) settings {
	var s settings
	var doc, extra yaml.Node

	dec := yaml.NewDecoder(bytes.NewReader(data))
	err := dec.Decode(&doc)
	if err == io.EOF {
		return s // An empty file sets nothing.
	}
	if err == nil {
		if err = dec.Decode(&extra); err == nil {
			c.addf(path, "this file has more than one YAML document. Keep all settings in one, without ---")
			return s
		}
	}
	if err != io.EOF {
		// The library's message can quote the file, so take only the line number from it.
		where := path
		if m := errorLine.FindStringSubmatch(err.Error()); m != nil {
			where += ", near line " + m[1]
		}
		c.addf(where, "this isn't valid YAML. Check the indentation, colons and quotes")
		return s
	}

	f := file{checker: c, path: path}
	root := doc.Content[0]
	if isNull(root) {
		return s
	}
	f.mapping(root, "the file must be a list of settings, such as \"mode: auto\"", settingNames,
		map[string]func(*yaml.Node){
			"token":   func(n *yaml.Node) { s.token = f.text(n, "token") },
			"hub":     func(n *yaml.Node) { s.hub = f.text(n, "hub") },
			"name":    func(n *yaml.Node) { s.name = f.text(n, "name") },
			"address": func(n *yaml.Node) { s.address = f.text(n, "address") },
			"mode":    func(n *yaml.Node) { s.mode = f.text(n, "mode") },
			"tags":    func(n *yaml.Node) { s.tags = f.tags(n) },
			"decoys":  func(n *yaml.Node) { s.decoys = f.decoys(n) },
		})
	return s
}

// file adds line numbers to a checker's messages.
type file struct {
	*checker
	path string
}

func (f file) where(n *yaml.Node) string {
	return fmt.Sprintf("%s, line %d", f.path, n.Line)
}

// mapping calls the handler for each name in a YAML mapping, and reports unknown and repeated names.
func (f file) mapping(n *yaml.Node, problem, known string, handlers map[string]func(*yaml.Node)) {
	if n.Kind != yaml.MappingNode {
		f.addf(f.where(n), "%s", problem)
		return
	}
	seen := map[string]bool{}
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		handle, ok := handlers[key.Value]
		switch {
		case !ok && safeName.MatchString(key.Value):
			f.addf(f.where(key), "there is no setting called %q here. Use %s", key.Value, known)
		case !ok:
			f.addf(f.where(key), "there is no such setting here. Use %s", known)
		case seen[key.Value]:
			f.addf(f.where(key), "%s is set more than once", key.Value)
		default:
			seen[key.Value] = true
			handle(value)
		}
	}
}

// text returns a single value, or nil if it's left blank.
func (f file) text(n *yaml.Node, name string) *item {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.ScalarNode {
		f.addf(f.where(n), "%s must be a single value", name)
		return nil
	}
	return &item{text: n.Value, where: f.where(n)}
}

// list returns the entries of a YAML list, or nil if it's left blank.
func (f file) list(n *yaml.Node, problem string) []*yaml.Node {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		f.addf(f.where(n), "%s", problem)
		return nil
	}
	return n.Content
}

func (f file) tags(n *yaml.Node) []item {
	var tags []item
	for _, entry := range f.list(n, "tags must be a list, such as [env=prod, team=data]") {
		if entry.Kind != yaml.ScalarNode {
			f.addf(f.where(entry), "each tag must be a single value, such as env=prod")
			continue
		}
		tags = append(tags, item{text: entry.Value, where: f.where(entry)})
	}
	return tags
}

func (f file) decoys(n *yaml.Node) []decoyItem {
	before := len(f.problems)
	var decoys []decoyItem
	for _, entry := range f.list(n, "decoys must be a list, with entries such as { type: ssh, port: 22 }") {
		// Start from empty values, so a missing type or port is reported on the entry's line.
		d := decoyItem{typ: item{where: f.where(entry)}, port: item{where: f.where(entry)}}
		set := func(to *item, name string) func(*yaml.Node) {
			return func(n *yaml.Node) {
				if v := f.text(n, name); v != nil {
					*to = *v
				}
			}
		}
		sofar := len(f.problems)
		f.mapping(entry, "each decoy must have a type and a port, such as { type: ssh, port: 22 }",
			"type and port", map[string]func(*yaml.Node){
				"type": set(&d.typ, "type"),
				"port": set(&d.port, "port"),
			})
		if len(f.problems) == sofar {
			decoys = append(decoys, d)
		}
	}
	if decoys == nil && len(f.problems) > before {
		return []decoyItem{}
	}
	return decoys
}

func isNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}
