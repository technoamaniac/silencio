package protobuf

import (
	"fmt"
	"strconv"
	"strings"
)

// fieldPath addresses nested fields by number, so "2.5" means field 5 inside every field 2.
type fieldPath []int

// parseFieldPath parses a dotted path such as "2.5".
func parseFieldPath(s string) (fieldPath, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	path := make(fieldPath, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n <= 0 || n > maxFieldNumber {
			return nil, fmt.Errorf("invalid field path %q: use positive field numbers separated by dots", s)
		}

		path = append(path, n)
	}

	return path, nil
}

// hasPath reports whether msg contains a field at path, following every occurrence of each intermediate field.
func hasPath(msg []byte, path fieldPath, depth int) bool {
	fields, err := parseMessage(msg, depth)
	if err != nil {
		return false
	}

	for _, f := range fields {
		if f.number != path[0] {
			continue
		}

		if len(path) == 1 || f.wireType == wireBytes && hasPath(f.payload, path[1:], depth+1) {
			return true
		}
	}

	return false
}
