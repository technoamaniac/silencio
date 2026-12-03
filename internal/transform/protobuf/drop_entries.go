package protobuf

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// dropEntries removes top-level entries of one repeated field that contain a marker or have a given nested field.
type dropEntries struct {
	field    int
	contains [][]byte
	has      fieldPath
}

// newDropEntries parses "field=2;has=1.5.16;contains=/a/|/b/", which needs field and at least one of has and contains.
func newDropEntries(value string) (rule.Transform, error) {
	opts, err := transform.ParseOptions(value, "field", "has", "contains")
	if err != nil {
		return nil, err
	}

	number, err := strconv.Atoi(opts["field"])
	if err != nil || number <= 0 || number > maxFieldNumber {
		return nil, errors.New("field: a positive field number is required")
	}

	if opts["has"] == "" && opts["contains"] == "" {
		return nil, errors.New("set has, contains, or both")
	}

	t := &dropEntries{field: number}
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
	fields, err := parseMessage(body, 0)
	if err != nil {
		return rule.Result{}, err
	}

	out := make([]byte, 0, len(body))
	removed := 0
	for _, f := range fields {
		if f.number == t.field && f.wireType == wireBytes && t.matches(f.payload) {
			removed++
			continue
		}

		out = append(out, f.raw...)
	}

	if removed == 0 {
		return rule.Result{}, nil
	}

	return rule.Result{Body: out, Removed: removed}, nil
}

// matches reports whether entry contains any marker or has the configured nested field.
func (t *dropEntries) matches(entry []byte) bool {
	for _, marker := range t.contains {
		if bytes.Contains(entry, marker) {
			return true
		}
	}

	return len(t.has) > 0 && hasPath(entry, t.has, 1)
}
