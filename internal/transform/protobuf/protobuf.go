// Package protobuf provides transforms that edit protobuf bodies by field number, without .proto files.
package protobuf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/transform"
)

// Register adds the protobuf-* modifiers to r.
func Register(r *transform.Registry) {
	r.Register("protobuf-drop", newDrop)
	r.Register("protobuf-drop-entries", newDropEntries)
	r.Register("protobuf-prune-items", newPruneItems)
}

// Wire types from the protobuf encoding; groups (3 and 4) are deprecated and treated as malformed.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

const (
	maxFieldNumber  = 1<<29 - 1
	minMarkerLength = 4
)

var errNotMessage = errors.New("not a protobuf message")

// field is one field of an encoded message.
type field struct {
	number   int
	wireType int
	raw      []byte // The tag and value exactly as encoded.
	payload  []byte // The value of a length-delimited field, nil otherwise.
}

// parseMessage splits msg into its fields, failing if msg is not a well-formed message or depth exceeds limits.ProtobufDepth.
func parseMessage(msg []byte, depth int) ([]field, error) {
	if depth > limits.ProtobufDepth {
		return nil, fmt.Errorf("nested deeper than %d messages", limits.ProtobufDepth)
	}

	var fields []field
	for b := msg; len(b) > 0; {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag>>3 == 0 || tag>>3 > maxFieldNumber {
			return nil, errNotMessage
		}

		f := field{number: int(tag >> 3), wireType: int(tag & 7)}
		size := n
		switch f.wireType {
		case wireVarint:
			_, m := binary.Uvarint(b[n:])
			if m <= 0 {
				return nil, errNotMessage
			}

			size += m
		case wireFixed64:
			size += 8
		case wireFixed32:
			size += 4
		case wireBytes:
			length, m := binary.Uvarint(b[n:])
			if m <= 0 || length > uint64(len(b)-n-m) {
				return nil, errNotMessage
			}

			f.payload = b[n+m : n+m+int(length)]
			size += m + int(length)
		default:
			return nil, errNotMessage
		}

		if size > len(b) {
			return nil, errNotMessage
		}

		f.raw = b[:size]
		fields = append(fields, f)
		b = b[size:]
	}

	return fields, nil
}

// parseMarkers splits "a|b" into markers, each at least minMarkerLength bytes so it doesn't match ordinary content by chance; empty means none.
func parseMarkers(value string) ([][]byte, error) {
	if value == "" {
		return nil, nil
	}

	var markers [][]byte
	for _, marker := range strings.Split(value, "|") {
		if len(marker) < minMarkerLength {
			return nil, fmt.Errorf("contains: markers must be at least %d characters so they don't match ordinary content", minMarkerLength)
		}

		markers = append(markers, []byte(marker))
	}

	return markers, nil
}

// appendBytesField appends a length-delimited field with the given number and payload to dst.
func appendBytesField(dst []byte, number int, payload []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(number)<<3|wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(payload)))

	return append(dst, payload...)
}
