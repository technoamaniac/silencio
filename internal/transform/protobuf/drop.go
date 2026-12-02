package protobuf

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/technoamaniac/silencio/internal/rule"
)

// drop removes every field at the configured paths, e.g. "$protobuf-drop=7|12.3".
type drop struct {
	paths []fieldPath
}

func newDrop(value string) (rule.Transform, error) {
	d := &drop{}
	for _, raw := range strings.Split(value, "|") {
		path, err := parseFieldPath(raw)
		if err != nil {
			return nil, err
		}

		d.paths = append(d.paths, path)
	}

	return d, nil
}

// Apply removes the configured fields from body.
func (d *drop) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	out, removed, err := dropPaths(body, d.paths, 0)
	if err != nil || removed == 0 {
		return rule.Result{}, err
	}

	return rule.Result{Body: out, Removed: removed}, nil
}

// dropPaths removes the fields at paths from msg, descending only along the paths and re-encoding the parents.
func dropPaths(msg []byte, paths []fieldPath, depth int) ([]byte, int, error) {
	fields, err := parseMessage(msg, depth)
	if err != nil {
		return nil, 0, err
	}

	out := make([]byte, 0, len(msg))
	removed := 0
	for _, f := range fields {
		var deeper []fieldPath
		dropHere := false
		for _, p := range paths {
			switch {
			case p[0] != f.number:
			case len(p) == 1:
				dropHere = true
			default:
				deeper = append(deeper, p[1:])
			}
		}

		if dropHere {
			removed++
			continue
		}

		if len(deeper) == 0 || f.wireType != wireBytes {
			out = append(out, f.raw...)
			continue
		}

		inner, n, err := dropPaths(f.payload, deeper, depth+1)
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
