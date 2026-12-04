// Package jsonbody provides transforms that edit JSON response bodies.
package jsonbody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// Register adds the json-* modifiers to r.
func Register(r *transform.Registry) {
	r.Register("json-prune", newPrune)
}

// prune deletes listed keys anywhere and drops list items that are, or wrap, a single-key object with a listed item key.
type prune struct {
	keys     map[string]bool
	items    map[string]bool
	wrappers [][]string
}

// newPrune parses "keys=a|b;items=c|d;wrappers=w.content", which needs keys, items, or both.
func newPrune(value string) (rule.Transform, error) {
	opts, err := transform.ParseOptions(value, "keys", "items", "wrappers")
	if err != nil {
		return nil, err
	}

	if opts["keys"] == "" && opts["items"] == "" {
		return nil, errors.New("set keys, items, or both")
	}

	if opts["wrappers"] != "" && opts["items"] == "" {
		return nil, errors.New("wrappers: only used with items")
	}

	p := &prune{keys: map[string]bool{}, items: map[string]bool{}}
	for _, k := range strings.Split(opts["keys"], "|") {
		p.keys[k] = k != ""
	}

	for _, item := range strings.Split(opts["items"], "|") {
		p.items[item] = item != ""
	}

	if opts["wrappers"] != "" {
		for _, w := range strings.Split(opts["wrappers"], "|") {
			p.wrappers = append(p.wrappers, strings.Split(w, "."))
		}
	}

	return p, nil
}

// Apply deletes the configured keys and items from body; the re-encoded JSON has its object keys sorted.
func (p *prune) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return rule.Result{}, fmt.Errorf("body is not JSON: %w", err)
	}

	// Re-encoding keeps only the decoded value, so anything after it, as in a stream of JSON lines, would be lost.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return rule.Result{}, errors.New("body holds more than one JSON value")
	}

	doc, removed := p.prune(doc)
	if removed == 0 {
		return rule.Result{}, nil
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return rule.Result{}, err
	}

	return rule.Result{Body: bytes.TrimSuffix(out.Bytes(), []byte("\n")), Removed: removed}, nil
}

// prune walks v, returning it without the configured keys and items and how many it removed.
func (p *prune) prune(v any) (any, int) {
	removed := 0
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if p.keys[k] {
				delete(v, k)
				removed++
				continue
			}

			var n int
			v[k], n = p.prune(child)
			removed += n
		}
	case []any:
		kept := v[:0]
		for _, item := range v {
			if p.isAdItem(item) {
				removed++
				continue
			}

			item, n := p.prune(item)
			removed += n
			kept = append(kept, item)
		}

		return kept, removed
	}

	return v, removed
}

// isAdItem reports whether item is a single-key object with a listed item key, directly or at the end of a wrapper path.
func (p *prune) isAdItem(item any) bool {
	isListedItem := func(v any) bool {
		obj, ok := v.(map[string]any)
		if !ok || len(obj) != 1 {
			return false
		}

		for k := range obj {
			return p.items[k]
		}

		return false
	}
	if isListedItem(item) {
		return true
	}

	for _, path := range p.wrappers {
		inner := item
		for _, key := range path {
			obj, ok := inner.(map[string]any)
			if !ok {
				inner = nil
				break
			}

			inner = obj[key]
		}

		if isListedItem(inner) {
			return true
		}
	}

	return false
}
