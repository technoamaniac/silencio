// Package transform maps ruleset modifiers that edit response bodies, like "$protobuf-drop", to constructors.
package transform

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/rule"
)

// ErrUnknownModifier is returned by Build for a modifier no transform registered.
var ErrUnknownModifier = errors.New("unknown modifier")

// Constructor validates a modifier's value and builds a ready-to-use Transform.
type Constructor func(value string) (rule.Transform, error)

// Registry holds the body-editing modifiers silencio can build; register everything at startup, after which it is safe for concurrent use.
type Registry struct {
	constructors map[string]Constructor
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{constructors: map[string]Constructor{}}
}

// Register adds a modifier and panics on duplicates, which are programming errors.
func (r *Registry) Register(modifier string, c Constructor) {
	if _, exists := r.constructors[modifier]; exists {
		panic("transform: duplicate modifier " + modifier)
	}

	r.constructors[modifier] = c
}

// Build constructs the transform for a modifier from its value.
func (r *Registry) Build(modifier, value string) (rule.Transform, error) {
	c, ok := r.constructors[modifier]
	if !ok {
		return nil, fmt.Errorf("%w $%s", ErrUnknownModifier, modifier)
	}

	t, err := c(value)
	if err != nil {
		return nil, fmt.Errorf("$%s: %w", modifier, err)
	}

	return t, nil
}

// Modifiers lists the registered modifiers in alphabetical order.
func (r *Registry) Modifiers() []string {
	return slices.Sorted(maps.Keys(r.constructors))
}

// ParseOptions splits a modifier value like "field=2;has=1.5" into its options, rejecting unknown and repeated keys.
func ParseOptions(value string, allowed ...string) (map[string]string, error) {
	opts := map[string]string{}
	for _, part := range strings.Split(value, ";") {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		switch {
		case !ok || val == "":
			return nil, fmt.Errorf("%q: write options as key=value, separated by ;", part)
		case !slices.Contains(allowed, key):
			return nil, fmt.Errorf("unknown option %q (known: %s)", key, strings.Join(allowed, ", "))
		case opts[key] != "":
			return nil, fmt.Errorf("option %q set twice", key)
		}

		opts[key] = val
	}

	return opts, nil
}
