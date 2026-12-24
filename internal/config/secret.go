package config

import (
	"fmt"
	"io"
)

const hidden = "[hidden]"

// Secret is text that must never be shown. However it's printed, logged or encoded, it reads "[hidden]".
type Secret struct {
	// A pointer, because fmt can't call Format on a Secret in another struct's private field. It prints what
	// is inside instead, and for a pointer that's only a memory address.
	value *string
}

// NewSecret returns a Secret that holds value.
func NewSecret(value string) Secret { return Secret{value: &value} }

// Reveal returns the real value. Use it only to send the secret where it belongs, never in a message.
func (s Secret) Reveal() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// String covers code that asks for the text directly.
func (s Secret) String() string { return hidden }

// Format covers the fmt and log packages, whatever the verb.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden) }

// MarshalText covers JSON, YAML and slog.
func (s Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }
