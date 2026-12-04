package protobuf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// dropEntries removes the entries of one repeated field, at the top level or nested, that contain a marker or have a given nested field.
type dropEntries struct {
	path     fieldPath
	contains [][]byte
	has      fieldPath
}

// newDropEntries parses "field=2;has=1.5.16;contains=/a/|/b/", which needs field (a number or a dotted path) and at least one of has and contains.
func newDropEntries(value string) (rule.Transform, error) {
	opts, err := transform.ParseOptions(value, "field", "has", "contains")
	if err != nil {
		return nil, err
	}

	path, err := parseFieldPath(opts["field"])
	if err != nil {
		return nil, fmt.Errorf("field: %w", err)
	}

	if opts["has"] == "" && opts["contains"] == "" {
		return nil, errors.New("set has, contains, or both")
	}

	t := &dropEntries{path: path}
	if opts["has"] != "" {
		if t.has, err = parseFieldPath(opts["has"]); err != nil {
			return nil, err
		}
	}

	if t.contains, err = parseMarkers(opts["contains"]); err != nil {
		return nil, err
	}

	return t, nil
}

// Apply removes the matching entries from body.
func (t *dropEntries) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	out, removed, err := t.dropAt(body, t.path, 0)
	if err != nil || removed == 0 {
		return rule.Result{}, err
	}

	return rule.Result{Body: out, Removed: removed}, nil
}

// dropAt removes the matching entries at path from msg, descending along the path and re-encoding the parents.
func (t *dropEntries) dropAt(msg []byte, path fieldPath, depth int) ([]byte, int, error) {
	fields, err := parseMessage(msg, depth)
	if err != nil {
		return nil, 0, err
	}

	out := make([]byte, 0, len(msg))
	removed := 0
	for _, f := range fields {
		if f.number != path[0] || f.wireType != wireBytes {
			out = append(out, f.raw...)
			continue
		}

		if len(path) == 1 {
			if t.isMatch(f.payload, depth+1) {
				removed++
				continue
			}

			out = append(out, f.raw...)

			continue
		}

		inner, n, err := t.dropAt(f.payload, path[1:], depth+1)
		if err != nil {
			return nil, 0, fmt.Errorf("field %d: %w", f.number, err)
		}

		if n == 0 {
			out = append(out, f.raw...)
			continue
		}

		out = appendBytesField(out, f.number, inner)
		removed += n
	}

	return out, removed, nil
}

// isMatch reports whether entry contains any marker or has the configured nested field.
func (t *dropEntries) isMatch(entry []byte, depth int) bool {
	for _, marker := range t.contains {
		if bytes.Contains(entry, marker) {
			return true
		}
	}

	return len(t.has) > 0 && hasPath(entry, t.has, depth)
}
