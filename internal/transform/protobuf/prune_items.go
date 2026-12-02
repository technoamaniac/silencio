package protobuf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// pruneItems removes list items made only of ad elements, then any ad element left, where an element's type is a field number.
type pruneItems struct {
	elementField int
	elementTag   []byte // The encoded tag of an element, used to skip subtrees that contain none.
	typePath     fieldPath
	types        map[int]bool
	contains     [][]byte // When set, an element of a listed type is only an ad if it holds one of these.
}

// elementCounts tallies the ad and other elements inside part of a message.
type elementCounts struct {
	ads, others int
}

// newPruneItems parses "element=10;type=20.1;types=900|901" with an optional "contains=marker|marker", where the first three are required.
func newPruneItems(value string) (rule.Transform, error) {
	opts, err := transform.ParseOptions(value, "element", "type", "types", "contains")
	if err != nil {
		return nil, err
	}

	element, err := strconv.Atoi(opts["element"])
	if err != nil || element <= 0 || element > maxFieldNumber {
		return nil, errors.New("element: a positive field number is required")
	}

	typePath, err := parseFieldPath(opts["type"])
	if err != nil {
		return nil, err
	}

	if opts["types"] == "" {
		return nil, errors.New("types: at least one type number is required")
	}

	t := &pruneItems{
		elementField: element,
		elementTag:   binary.AppendUvarint(nil, uint64(element)<<3|wireBytes),
		typePath:     typePath,
		types:        map[int]bool{},
	}
	for _, raw := range strings.Split(opts["types"], "|") {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return nil, errors.New("types: use positive field numbers separated by |")
		}

		t.types[n] = true
	}

	for _, marker := range strings.Split(opts["contains"], "|") {
		if opts["contains"] == "" {
			break
		}

		if len(marker) < minMarkerLength {
			return nil, fmt.Errorf("contains: markers must be at least %d characters", minMarkerLength)
		}

		t.contains = append(t.contains, []byte(marker))
	}

	return t, nil
}

// Apply removes whole ad items where they sit among other items, then standalone ad elements.
func (t *pruneItems) Apply(_ context.Context, _ *http.Request, body []byte) (rule.Result, error) {
	if !bytes.Contains(body, t.elementTag) {
		return rule.Result{}, nil
	}

	withoutItems, removedItems, _, err := t.dropAdItems(body, 0)
	if err != nil {
		return rule.Result{}, err
	}

	out, removedElements, err := t.removeAdElements(withoutItems, 0)
	if err != nil {
		return rule.Result{}, err
	}

	if removedItems+removedElements == 0 {
		return rule.Result{}, nil
	}

	return rule.Result{Body: out, Removed: removedItems + removedElements}, nil
}

// dropAdItems works bottom-up, dropping list entries made only of ad elements when a sibling entry is not, and returns the elements msg still holds.
func (t *pruneItems) dropAdItems(msg []byte, depth int) ([]byte, int, elementCounts, error) {
	fields, err := parseMessage(msg, depth)
	if err != nil {
		return nil, 0, elementCounts{}, err
	}

	type entry struct {
		field   field
		payload []byte
		changed bool
		counts  elementCounts
	}
	entries := make([]entry, len(fields))
	listSize := map[int]int{}
	hasOtherEntry := map[int]bool{}
	removed := 0
	for i, f := range fields {
		e := entry{field: f, payload: f.payload}
		if f.wireType == wireBytes {
			if bytes.Contains(f.payload, t.elementTag) {
				if inner, n, counts, err := t.dropAdItems(f.payload, depth+1); err == nil {
					e.payload, e.changed, e.counts = inner, n > 0, counts
					removed += n
				}
			}

			if f.number == t.elementField {
				if t.isAd(f.payload) {
					e.counts.ads++
				} else {
					e.counts.others++
				}
			}

			listSize[f.number]++
			if e.counts.ads == 0 || e.counts.others > 0 {
				hasOtherEntry[f.number] = true
			}
		}

		entries[i] = e
	}

	out := make([]byte, 0, len(msg))
	var total elementCounts
	for _, e := range entries {
		pureAd := e.counts.ads > 0 && e.counts.others == 0
		if pureAd && listSize[e.field.number] >= 2 && hasOtherEntry[e.field.number] {
			removed++
			continue
		}

		total.ads += e.counts.ads
		total.others += e.counts.others
		if e.changed {
			out = appendBytesField(out, e.field.number, e.payload)
		} else {
			out = append(out, e.field.raw...)
		}
	}

	return out, removed, total, nil
}

// removeAdElements removes every ad element still in msg, such as standalone ad slots.
func (t *pruneItems) removeAdElements(msg []byte, depth int) ([]byte, int, error) {
	fields, err := parseMessage(msg, depth)
	if err != nil {
		return nil, 0, err
	}

	out := make([]byte, 0, len(msg))
	removed := 0
	for _, f := range fields {
		switch {
		case f.wireType != wireBytes:
			out = append(out, f.raw...)
		case f.number == t.elementField && t.isAd(f.payload):
			removed++
		case bytes.Contains(f.payload, t.elementTag):
			inner, n, err := t.removeAdElements(f.payload, depth+1)
			if err != nil || n == 0 {
				out = append(out, f.raw...)
				continue
			}

			out = appendBytesField(out, f.number, inner)
			removed += n
		default:
			out = append(out, f.raw...)
		}
	}

	return out, removed, nil
}

// isAd reports whether element's type, the number of the first length-delimited field found at typePath, is an ad type.
func (t *pruneItems) isAd(element []byte) bool {
	msg := element
	for depth, number := range t.typePath {
		fields, err := parseMessage(msg, depth)
		if err != nil {
			return false
		}

		i := slices.IndexFunc(fields, func(f field) bool { return f.number == number && f.wireType == wireBytes })
		if i < 0 {
			return false
		}

		msg = fields[i].payload
	}

	fields, err := parseMessage(msg, len(t.typePath))
	if err != nil {
		return false
	}

	i := slices.IndexFunc(fields, func(f field) bool { return f.wireType == wireBytes })
	if i < 0 || !t.types[fields[i].number] {
		return false
	}

	return len(t.contains) == 0 || slices.ContainsFunc(t.contains, func(marker []byte) bool { return bytes.Contains(element, marker) })
}
