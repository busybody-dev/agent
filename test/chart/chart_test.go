package chart

import (
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/busybody-dev/agent/internal/config"
	"go.yaml.in/yaml/v3"
)

const folder = "../../charts/agent"

type object = map[string]any

// helm runs Helm with these values for the chart. The pipeline always has Helm.
func helm(t *testing.T, values string, args ...string) (string, error) {
	t.Helper()
	program, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip("this needs Helm")
	}
	// Go reuses a test's result until a file that the test read changes. It doesn't know what Helm reads.
	err = filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_, err = os.ReadFile(path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(file, []byte(values), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(program, append(args, "--values", file)...).CombinedOutput()
	return string(out), err
}

// render returns what the chart makes with these values, by kind.
func render(t *testing.T, release, values string) map[string]object {
	t.Helper()
	out, err := helm(t, values, "template", release, folder)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return objects(t, out)
}

func objects(t *testing.T, manifest string) map[string]object {
	t.Helper()
	all := map[string]object{}
	for _, doc := range strings.Split(manifest, "\n---\n") {
		if o := decode[object](t, doc); o != nil {
			all[o["kind"].(string)] = o
		}
	}
	return all
}

func decode[T any](t *testing.T, text string) T {
	t.Helper()
	var value T
	if err := yaml.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return value
}

// at returns what is at a path such as "spec.ports.0.name", or nil.
func at(value any, path string) any {
	for _, key := range strings.Split(path, ".") {
		switch v := value.(type) {
		case object:
			value = v[key]
		case []any:
			if key != "0" || len(v) == 0 {
				return nil
			}
			value = v[0]
		default:
			return nil
		}
	}
	return value
}

const (
	pod       = "spec.template."
	container = pod + "spec.containers.0."
)

func env(o map[string]object) object {
	vars := object{}
	for _, v := range at(o["Deployment"], container+"env").([]any) {
		vars[v.(object)["name"].(string)] = v.(object)["value"]
	}
	return vars
}

const minimal = "token: secret\ndecoys: [{type: ssh, port: 22}]\n"

func want(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

func TestLint(t *testing.T) {
	if out, err := helm(t, minimal, "lint", "--strict", folder); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestDefaults(t *testing.T) {
	o := render(t, "fake.db", minimal)
	want(t, "objects", slices.Sorted(maps.Keys(o)), []string{"Deployment", "Secret", "Service"})
	want(t, "environment", env(o), object{"BUSYBODY_TOKEN": nil, "BUSYBODY_NAME": "fake.db", "BUSYBODY_DECOYS": "ssh:22"})
	want(t, "token", at(o["Secret"], "stringData.token"), "secret")
	want(t, "secret", at(o["Secret"], "metadata.name"), "fake.db")
	want(t, "secret in use", at(o["Deployment"], container+"env.0.valueFrom.secretKeyRef"), object{"name": "fake.db", "key": "token"})
	want(t, "deployment", at(o["Deployment"], "metadata.name"), "fake.db")
	want(t, "image", at(o["Deployment"], container+"image"), "ghcr.io/busybody-dev/agent:0.0.0")
	want(t, "service", at(o["Service"], "metadata.name"), "fake-db") // A service's name can't have a dot.
	want(t, "service type", at(o["Service"], "spec.type"), "ClusterIP")
	want(t, "traffic policy", at(o["Service"], "spec.externalTrafficPolicy"), nil) // Only for the other types.
	// With the name of the installation, so that two fake hosts in one namespace never share a service.
	selector := object{"app.kubernetes.io/name": "agent", "app.kubernetes.io/instance": "fake.db"}
	labels := object{"app.kubernetes.io/name": "agent", "app.kubernetes.io/instance": "fake.db", "app.kubernetes.io/managed-by": "Helm"}
	for kind, version := range map[string]string{"Deployment": "apps/v1", "Secret": "v1", "Service": "v1"} {
		want(t, "version of "+kind, o[kind]["apiVersion"], version)
		want(t, "labels of "+kind, at(o[kind], "metadata.labels"), labels)
	}
	want(t, "service selector", at(o["Service"], "spec.selector"), selector)
	want(t, "pod labels", at(o["Deployment"], pod+"metadata.labels"), selector)
	want(t, "selector", at(o["Deployment"], "spec.selector.matchLabels"), selector)

	// Attackers may be able to read the service, so it mustn't give the decoys away.
	if service, _ := json.Marshal(o["Service"]); strings.Contains(strings.ToLower(string(service)), "busybody") {
		t.Errorf("the service mentions Busybody: %s", service)
	}
}

func TestPorts(t *testing.T) {
	o := render(t, "a", "token: x\ndecoys: [{type: tcp, port: 53}, {type: udp, port: 53}, {type: http, port: 65535}, {type: ssh, port: 1}]")
	want(t, "decoys", env(o)["BUSYBODY_DECOYS"], "tcp:53,udp:53,http:65535,ssh:1")
	want(t, "ports", at(o["Service"], "spec.ports"), []any{
		object{"name": "tcp-53", "port": 53, "protocol": "TCP"}, object{"name": "udp-53", "port": 53, "protocol": "UDP"},
		object{"name": "http-65535", "port": 65535, "protocol": "TCP"}, object{"name": "ssh-1", "port": 1, "protocol": "TCP"},
	})
}

func TestToken(t *testing.T) {
	o := render(t, "a", "existingSecret: mine\ndecoys: [{type: ssh, port: 22}]")
	want(t, "secret", o["Secret"], object(nil))
	want(t, "secret in use", at(o["Deployment"], container+"env.0.valueFrom.secretKeyRef.name"), "mine")
	want(t, "annotations", at(o["Deployment"], pod+"metadata.annotations"), nil)

	// Kubernetes restarts the agent only if something in the pod changes.
	before, after := render(t, "a", minimal), render(t, "a", strings.Replace(minimal, "secret", "other", 1))
	if reflect.DeepEqual(before["Deployment"], after["Deployment"]) {
		t.Error("a new token doesn't restart the agent")
	}
	if deployment, _ := json.Marshal(after["Deployment"]); strings.Contains(string(deployment), "other") {
		t.Errorf("the token is in the deployment: %s", deployment)
	}
	for _, odd := range []string{`a"b\c`, "{{ x }}", "#: 'y'", "1e3", "true"} {
		quoted, _ := json.Marshal(odd)
		o := render(t, "a", "token: "+string(quoted)+"\ndecoys: [{type: ssh, port: 22}]")
		want(t, "token", at(o["Secret"], "stringData.token"), odd)
	}
}

// every value has a different setting here, and what that must change.
var every = map[string]struct{ value, kind, path, want string }{
	"token":            {`other`, "Secret", "stringData.token", `other`},
	"existingSecret":   {`mine`, "Deployment", container + "env.0.valueFrom.secretKeyRef.name", `mine`},
	"name":             {`fake-1`, "", "BUSYBODY_NAME", `fake-1`},
	"tags":             {`[env=prod, "a: b"]`, "", "BUSYBODY_TAGS", `"env=prod,a: b"`},
	"address":          {`192.0.2.9`, "", "BUSYBODY_ADDRESS", `192.0.2.9`},
	"mode":             {`listener`, "", "BUSYBODY_MODE", `listener`},
	"hub":              {`https://hub.example.com`, "", "BUSYBODY_HUB", `https://hub.example.com`},
	"decoys":           {`[{type: http, port: 80}]`, "", "BUSYBODY_DECOYS", `http:80`},
	"env":              {`[{name: HTTPS_PROXY, value: "http://proxy:1"}]`, "", "HTTPS_PROXY", `http://proxy:1`},
	"volumes":          {`[{name: a, emptyDir: {}}]`, "Deployment", pod + "spec.volumes", ``},
	"volumeMounts":     {`[{name: a, mountPath: /a}]`, "Deployment", container + "volumeMounts", ``},
	"imagePullSecrets": {`[{name: a}]`, "Deployment", pod + "spec.imagePullSecrets", ``},
	"podAnnotations":   {`{a: b}`, "Deployment", pod + "metadata.annotations.a", `b`},
	"podLabels":        {`{a: b}`, "Deployment", pod + "metadata.labels.a", `b`},
	"resources":        {`{limits: {memory: 100Mi}}`, "Deployment", container + "resources", ``},
	"nodeSelector":     {`{a: b}`, "Deployment", pod + "spec.nodeSelector", ``},
	"tolerations":      {`[{operator: Exists}]`, "Deployment", pod + "spec.tolerations", ``},
	"affinity":         {`{nodeAffinity: {}}`, "Deployment", pod + "spec.affinity", ``},

	"service.name":        {`postgres-backup`, "Service", "metadata.name", `postgres-backup`},
	"service.type":        {`LoadBalancer`, "Service", "spec.type", `LoadBalancer`},
	"service.annotations": {`{a: b}`, "Service", "metadata.annotations", ``},
	"image.repository":    {`example.com/a`, "Deployment", container + "image", `example.com/a:0.0.0`},
	"image.tag":           {`"2026.1225.1"`, "Deployment", container + "image", `ghcr.io/busybody-dev/agent:2026.1225.1`},
	"image.pullPolicy":    {`Always`, "Deployment", container + "imagePullPolicy", `Always`},
}

func TestEveryValue(t *testing.T) {
	defaults := render(t, "a", minimal)
	for name, tt := range every {
		t.Run(name, func(t *testing.T) {
			values := object{"token": "secret", "decoys": []any{object{"type": "ssh", "port": 22}}}
			if name == "existingSecret" {
				delete(values, "token")
			}
			if tt.want == "" {
				tt.want = tt.value // It's passed on as it is.
			}
			value, wanted := decode[any](t, tt.value), decode[any](t, tt.want)
			if group, key, grouped := strings.Cut(name, "."); grouped {
				values[group] = object{key: value}
			} else {
				values[name] = value
			}
			text, err := yaml.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			find := func(o map[string]object) any {
				if tt.kind == "" {
					return env(o)[tt.path]
				}
				return at(o[tt.kind], tt.path)
			}
			o := render(t, "a", string(text))
			want(t, tt.path, find(o), wanted)
			if reflect.DeepEqual(find(defaults), wanted) {
				t.Error("that is the default, so this tests nothing")
			}
			if err := agentAccepts(t, o); err != nil {
				t.Error(err)
			}
		})
	}
	for _, kind := range []string{"NodePort", "LoadBalancer"} {
		o := render(t, "a", minimal+"service: {type: "+kind+"}")
		want(t, "traffic policy of "+kind, at(o["Service"], "spec.externalTrafficPolicy"), "Local")
	}
	const capabilities = container + "securityContext.capabilities"
	want(t, "capabilities", at(defaults["Deployment"], capabilities), object{"drop": []any{"ALL"}, "add": []any{"NET_RAW"}})
	want(t, "capabilities without packet mode", at(render(t, "a", minimal+"mode: listener")["Deployment"], capabilities), object{"drop": []any{"ALL"}})
}

// agentAccepts gives the variables from the chart to the agent's own check.
func agentAccepts(t *testing.T, o map[string]object) error {
	t.Helper()
	environ := []string{"BUSYBODY_TOKEN=secret"}
	for name, value := range env(o) {
		if text, ok := value.(string); ok {
			environ = append(environ, name+"="+text)
		}
	}
	_, err := config.Load(filepath.Join(t.TempDir(), "none"), environ, os.Hostname)
	return err
}

// The values, their check and the docs are in four places, and must stay the same.
func TestNothingIsLeftBehind(t *testing.T) {
	values, schema := decode[object](t, read(t, folder+"/values.yaml")), decode[object](t, read(t, folder+"/values.schema.json"))
	properties := schema["properties"].(object)
	delete(properties, "global") // Helm adds this one by itself.
	var inValues, inSchema []string
	for name, value := range values {
		if name == "service" || name == "image" {
			for key := range value.(object) {
				inValues = append(inValues, name+"."+key)
			}
		} else {
			inValues = append(inValues, name)
		}
	}
	for name, value := range properties {
		if fields, ok := value.(object)["properties"].(object); ok {
			for key := range fields {
				inSchema = append(inSchema, name+"."+key)
			}
		} else {
			inSchema = append(inSchema, name)
		}
	}
	tested := slices.Sorted(maps.Keys(every))
	slices.Sort(inValues)
	slices.Sort(inSchema)
	want(t, "values", inValues, tested)
	want(t, "values in the schema", inSchema, tested)

	docs := read(t, "../../docs/configuration.md")
	settings, rest, _ := strings.Cut(docs, "\n## With a file")
	for _, name := range firstCells(settings) {
		if _, ok := values[name]; !ok {
			t.Errorf("the chart doesn't have the setting %q", name)
		}
	}
	_, rest, _ = strings.Cut(rest, "\n## Decoys")
	table, _, _ := strings.Cut(rest, "\n## ")
	var types []string
	for _, typ := range at(properties, "decoys.items.properties.type.enum").([]any) {
		types = append(types, typ.(string))
		if err := agentAccepts(t, render(t, "a", "token: x\ndecoys: [{type: "+typ.(string)+", port: 1}]")); err != nil {
			t.Error(err)
		}
	}
	want(t, "types of decoys", types, firstCells(table))
}

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// firstCells returns the names in the first column of the tables.
func firstCells(text string) []string {
	var cells []string
	for _, m := range regexp.MustCompile("(?m)^\\| `(\\w+)`").FindAllStringSubmatch(text, -1) {
		cells = append(cells, m[1])
	}
	return cells
}

func TestRefuses(t *testing.T) {
	const decoys = "decoys: [{type: ssh, port: 22}]\n"
	for name, tt := range map[string]struct{ values, says string }{
		"nothing":            {"", "The agent needs"},
		"no token":           {decoys, "The agent needs a token."},
		"no decoys":          {"token: hush", "The agent needs at least one decoy."},
		"two tokens":         {"token: hush\nexistingSecret: a\n" + decoys, "token and existingSecret are both set."},
		"token isn't text":   {"token: 5\n" + decoys, "/token"},
		"unknown value":      {"token: hush\nmodee: auto\n" + decoys, "modee"},
		"unknown in a decoy": {"token: hush\ndecoys: [{type: ssh, prt: 22, port: 22}]", "prt"},
		"unknown in service": {"token: hush\nservice: {nam: x}\n" + decoys, "nam"},
		"unknown in image":   {"token: hush\nimage: {tg: x}\n" + decoys, "tg"},
		"type of decoy":      {"token: hush\ndecoys: [{type: shh, port: 22}]", "/decoys/0/type"},
		"no type":            {"token: hush\ndecoys: [{port: 22}]", "type"},
		"no port":            {"token: hush\ndecoys: [{type: ssh}]", "port"},
		"port 0":             {"token: hush\ndecoys: [{type: ssh, port: 0}]", "/decoys/0/port"},
		"port 65536":         {"token: hush\ndecoys: [{type: ssh, port: 65536}]", "/decoys/0/port"},
		"port isn't whole":   {"token: hush\ndecoys: [{type: ssh, port: 2.5}]", "/decoys/0/port"},
		"mode":               {"token: hush\nmode: packet\n" + decoys, "/mode"},
		"service type":       {"token: hush\nservice: {type: ExternalName}\n" + decoys, "/service/type"},
		"tag with a comma":   {"token: hush\ntags: ['a,b']\n" + decoys, "/tags/0"},
		"empty tag":          {"token: hush\ntags: ['']\n" + decoys, "/tags/0"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, tt.values, "template", "a", folder)
			if err == nil || !strings.Contains(out, tt.says) || strings.Contains(out, "hush") {
				t.Errorf("%v, and it printed:\n%s\nwant %q, and never the token", err, out, tt.says)
			}
		})
	}
}

// The pipeline puts the digest of the image in the chart, so do the same with a copy.
func TestImageDigest(t *testing.T) {
	const digest = "sha256:0123"
	chart := t.TempDir()
	if err := os.CopyFS(chart, os.DirFS(folder)); err != nil {
		t.Fatal(err)
	}
	info := strings.Replace(read(t, folder+"/Chart.yaml"), `imageDigest: ""`, "imageDigest: "+digest, 1)
	if err := os.WriteFile(chart+"/Chart.yaml", []byte(info), 0o600); err != nil {
		t.Fatal(err)
	}
	for values, image := range map[string]string{
		"":                            "ghcr.io/busybody-dev/agent:0.0.0@" + digest,
		"image: {pullPolicy: Always}": "ghcr.io/busybody-dev/agent:0.0.0@" + digest,
		// The digest is only right for the default image.
		"image: {tag: 2026.1225.1}":                              "ghcr.io/busybody-dev/agent:2026.1225.1",
		"image: {repository: example.com/a}":                     "example.com/a:0.0.0",
		"image: {repository: example.com/a, tag: '1@sha256:45'}": "example.com/a:1@sha256:45",
	} {
		out, err := helm(t, minimal+values, "template", "a", chart)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		want(t, "image with "+values, at(objects(t, out)["Deployment"], container+"image"), image)
	}
}

// Helm shows the notes only when it installs, which takes a cluster. So put them in a copy of the chart, as a manifest.
func TestNotes(t *testing.T) {
	chart := t.TempDir()
	if err := os.CopyFS(chart, os.DirFS(folder)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(chart+"/templates/NOTES.txt", chart+"/notes"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chart+"/templates/notes.yaml", []byte(`{kind: Notes, text: {{ tpl (.Files.Get "notes") . | quote }}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		values string
		says   []string
		not    string
	}{
		{minimal, []string{"a is a fake host with 1 decoy.", "kubectl logs deployment/a --namespace decoys\n", "mode: listener"}, "secret"},
		{"name: b\ntoken: x\nmode: listener\ndecoys: [{type: ssh, port: 1}, {type: ssh, port: 2}]",
			[]string{"b is a fake host with 2 decoys.", "kubectl logs deployment/a --namespace decoys\n"}, "NET_RAW"},
	} {
		out, err := helm(t, tt.values, "template", "a", chart, "--namespace", "decoys", "--show-only", "templates/notes.yaml")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		notes := objects(t, out)["Notes"]["text"].(string)
		for _, says := range tt.says {
			if !strings.Contains(notes, says) {
				t.Errorf("the notes don't say %q:\n%s", says, notes)
			}
		}
		if strings.Contains(notes, tt.not) {
			t.Errorf("the notes have %q:\n%s", tt.not, notes)
		}
	}
}

func TestRefusesTheWrongKind(t *testing.T) {
	for name, tt := range every {
		wrong := "[[]]"
		if strings.HasPrefix(tt.value, "[") {
			wrong = "text"
		}
		path := "/" + strings.ReplaceAll(name, ".", "/")
		if group, key, grouped := strings.Cut(name, "."); grouped {
			name, wrong = group, "{"+key+": "+wrong+"}"
		}
		values := object{"token": "x", "decoys": []any{object{"type": "ssh", "port": 22}}}
		values[name] = decode[any](t, wrong)
		text, _ := yaml.Marshal(values)
		if out, err := helm(t, string(text), "template", "a", folder); err == nil || !strings.Contains(out, "'"+path+"'") {
			t.Errorf("%s: %v\n%s", path, err, out)
		}
	}
	for _, values := range []string{"service: text", "image: text", "decoys: [ssh]", "tags: [1]"} {
		if out, err := helm(t, values, "template", "a", folder); err == nil || !strings.Contains(out, "want ") {
			t.Errorf("%s: %v\n%s", values, err, out)
		}
	}
	// Helm adds this one when the chart is part of another.
	render(t, "a", minimal+"global: {a: b}")
}

// The docs also have a manifest for people without Helm. Both must run the agent in the same way.
func TestSameAsTheManifest(t *testing.T) {
	blocks := map[string]string{}
	for _, m := range regexp.MustCompile("(?ms)^```yaml\n(.*?)^```$").FindAllStringSubmatch(read(t, "../../docs/install.md"), -1) {
		for _, part := range []string{"kind: Deployment", "\ndecoys:"} {
			if strings.Contains(m[1], part) {
				blocks[part] = m[1]
			}
		}
	}
	manifest, chart := objects(t, blocks["kind: Deployment"]), render(t, "fake-db-01", blocks["\ndecoys:"])
	for _, o := range []map[string]object{manifest, chart} {
		c := at(o["Deployment"], container[:len(container)-1]).(object)
		delete(c, "image")
		delete(c, "imagePullPolicy")
		for _, port := range at(o["Service"], "spec.ports").([]any) {
			delete(port.(object), "name")
			if port.(object)["protocol"] == nil {
				port.(object)["protocol"] = "TCP" // The default.
			}
		}
	}
	for path, kind := range map[string]string{pod + "spec": "Deployment", "spec.replicas": "Deployment", "spec.strategy": "Deployment",
		"spec.ports": "Service", "metadata.name": "Service"} {
		if at(manifest[kind], path) == nil {
			t.Errorf("the manifest has no %s in its %s", path, kind)
		}
		want(t, path+" in the chart", at(chart[kind], path), at(manifest[kind], path))
	}
}
