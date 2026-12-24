package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestSecretReveal(t *testing.T) {
	if got := NewSecret(secret).Reveal(); got != secret {
		t.Errorf("Reveal() = %q, want %q", got, secret)
	}
	if got := (Secret{}).Reveal(); got != "" {
		t.Errorf("Reveal() of an empty Secret = %q, want nothing", got)
	}
}

func TestSecretIsHidden(t *testing.T) {
	s := NewSecret(secret)
	cfg := Config{Token: s}
	private := struct{ token Secret }{s}
	nested := struct{ cfg *Config }{&cfg}

	shown := map[string]string{"String": s.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%T", "%p", "%10.3s"} {
		for name, v := range map[string]any{"secret": s, "pointer": &s, "config": cfg, "config pointer": &cfg,
			"list": []Secret{s}, "map": map[string]Secret{"token": s}, "private field": private,
			"nested private field": nested, "error": fmt.Errorf("wrapped: %w", errors.New(fmt.Sprint(s)))} {
			shown[name+" "+verb] = fmt.Sprintf(verb, v)
		}
	}
	for name, encode := range map[string]func(any) ([]byte, error){"JSON": json.Marshal, "YAML": yaml.Marshal} {
		out, err := encode(cfg)
		if err != nil {
			t.Fatal(err)
		}
		shown[name] = string(out)
	}
	var buf bytes.Buffer
	log.New(&buf, "", 0).Print("settings ", cfg, s)
	for _, handler := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		slog.New(handler).Info("settings", "config", cfg, "token", s, "private", private)
	}
	shown["log"] = buf.String()

	for name, text := range shown {
		// %x prints text as hex, so look for that too.
		for _, leak := range []string{secret, secret[:3], fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret)} {
			if strings.Contains(text, leak) {
				t.Errorf("%s shows the secret: %s", name, text)
			}
		}
	}
	for _, name := range []string{"String", "secret %v", "secret %x", "config %+v", "JSON", "YAML", "log"} {
		if !strings.Contains(shown[name], hidden) {
			t.Errorf("%s = %q, want it to say %s", name, shown[name], hidden)
		}
	}
}
