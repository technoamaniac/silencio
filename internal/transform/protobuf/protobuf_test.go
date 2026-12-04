package protobuf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/technoamaniac/silencio/internal/rule"
)

// Synthetic message builders; tests never use captured traffic.
func bytesField(number int, payload ...[]byte) []byte {
	return appendBytesField(nil, number, bytes.Join(payload, nil))
}

func varintField(number int, v uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, uint64(number)<<3|wireVarint), v)
}

func message(fields ...[]byte) []byte {
	return bytes.Join(fields, nil)
}

// applyTransform builds the transform for a modifier value and applies it to body.
func applyTransform(t *testing.T, newTransform func(string) (rule.Transform, error), value string, body []byte) (rule.Result, error) {
	t.Helper()
	tr, err := newTransform(value)
	if err != nil {
		t.Fatalf("building %q: %v", value, err)
	}

	return tr.Apply(t.Context(), nil, body)
}

func TestParseMessageRejectsNonProtobuf(t *testing.T) {
	for _, body := range []string{"<html>", "{\"a\":1}", "\x0a\x05ab"} {
		if _, err := parseMessage([]byte(body), 0); err == nil {
			t.Errorf("parseMessage(%q) succeeded, want an error", body)
		}
	}
}

func TestDrop(t *testing.T) {
	body := message(
		varintField(1, 150),
		bytesField(7, []byte("ad placement")),
		bytesField(12, varintField(3, 1), varintField(4, 2)),
		bytesField(7, []byte("another")),
	)
	tests := []struct {
		name        string
		value       string
		want        []byte
		wantRemoved int
	}{
		{name: "top-level repeated field", value: "7", want: message(varintField(1, 150), bytesField(12, varintField(3, 1), varintField(4, 2))), wantRemoved: 2},
		{name: "nested field", value: "12.3", want: message(varintField(1, 150), bytesField(7, []byte("ad placement")), bytesField(12, varintField(4, 2)), bytesField(7, []byte("another"))), wantRemoved: 1},
		{name: "absent field", value: "99|12.9", want: nil, wantRemoved: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyTransform(t, newDrop, tt.value, body)
			if err != nil {
				t.Fatal(err)
			}

			if got.Removed != tt.wantRemoved || !bytes.Equal(got.Body, tt.want) {
				t.Errorf("drop %s = (%x, %d), want (%x, %d)", tt.value, got.Body, got.Removed, tt.want, tt.wantRemoved)
			}
		})
	}
}

func TestDropEntries(t *testing.T) {
	organic := bytesField(2, bytesField(1, bytesField(5, []byte("video")), varintField(8, 1)))
	flagged := bytesField(2, bytesField(1, bytesField(5, varintField(16, 1))))
	marked := bytesField(2, bytesField(1, []byte("https://ads.example.net/pagead/adview?x")))
	tabs := bytesField(5, bytesField(1, []byte("tab-home")), bytesField(1, []byte("tab-hidden")), bytesField(2, []byte("tab-hidden")))
	body := message(varintField(1, 1), organic, flagged, marked, organic, tabs)

	tests := []struct {
		name        string
		value       string
		want        []byte
		wantRemoved int
	}{
		{name: "has field", value: "field=2;has=1.5.16", want: message(varintField(1, 1), organic, marked, organic, tabs), wantRemoved: 1},
		{name: "contains marker", value: "field=2;contains=/pagead/adview|/never/", want: message(varintField(1, 1), organic, flagged, organic, tabs), wantRemoved: 1},
		{name: "either condition", value: "field=2;has=1.5.16;contains=/pagead/adview", want: message(varintField(1, 1), organic, organic, tabs), wantRemoved: 2},
		{name: "other field untouched", value: "field=3;contains=/pagead/adview", want: nil, wantRemoved: 0},
		{name: "nested entries", value: "field=5.1;contains=tab-hidden", want: message(varintField(1, 1), organic, flagged, marked, organic, bytesField(5, bytesField(1, []byte("tab-home")), bytesField(2, []byte("tab-hidden")))), wantRemoved: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyTransform(t, newDropEntries, tt.value, body)
			if err != nil {
				t.Fatal(err)
			}

			if got.Removed != tt.wantRemoved || !bytes.Equal(got.Body, tt.want) {
				t.Errorf("drop-entries %s = (%x, %d), want (%x, %d)", tt.value, got.Body, got.Removed, tt.want, tt.wantRemoved)
			}
		})
	}
}

func TestPruneItems(t *testing.T) {
	const options = "element=10;type=20.1;types=900|901"
	// element builds an element of the given type: field 10 holding 20 → 1 → a first length-delimited field numbered typ.
	element := func(typ int) []byte {
		return bytesField(10, bytesField(20, bytesField(1, bytesField(typ, []byte("x")))))
	}
	card := func(typ int) []byte { return bytesField(2, element(typ)) }

	tests := []struct {
		name        string
		body        []byte
		want        []byte
		wantRemoved int
	}{
		{
			name:        "ad cards among organic cards are dropped whole",
			body:        bytesField(5, card(900), card(42), card(901)),
			want:        bytesField(5, card(42)),
			wantRemoved: 2,
		},
		{
			name:        "standalone ad element is removed in place",
			body:        message(varintField(1, 1), bytesField(3, element(900))),
			want:        message(varintField(1, 1), bytesField(3)),
			wantRemoved: 1,
		},
		{
			name:        "card mixing ad and organic elements is kept, its ad element removed",
			body:        message(bytesField(2, element(900), element(42)), card(42)),
			want:        message(bytesField(2, element(42)), card(42)),
			wantRemoved: 1,
		},
		{
			name:        "no ad types",
			body:        message(card(42), card(43)),
			want:        nil,
			wantRemoved: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyTransform(t, newPruneItems, options, tt.body)
			if err != nil {
				t.Fatal(err)
			}

			if got.Removed != tt.wantRemoved || !bytes.Equal(got.Body, tt.want) {
				t.Errorf("prune-items = (%x, %d), want (%x, %d)", got.Body, got.Removed, tt.want, tt.wantRemoved)
			}
		})
	}
}

func TestPruneItemsContains(t *testing.T) {
	// header builds an element of type 900 whose payload is text, so only some type-900 elements hold the marker.
	header := func(text string) []byte {
		return bytesField(10, bytesField(20, bytesField(1, bytesField(900, []byte(text)))))
	}
	body := message(bytesField(3, header("Show fewer things")), bytesField(3, header("Something else")))
	want := bytesField(3, header("Something else"))

	got, err := applyTransform(t, newPruneItems, "element=10;type=20.1;types=900;contains=fewer things", body)
	if err != nil {
		t.Fatal(err)
	}

	if got.Removed != 1 || !bytes.Equal(got.Body, want) {
		t.Errorf("prune-items with contains = (%x, %d), want only the marked element removed: (%x, 1)", got.Body, got.Removed, want)
	}
}

func TestConstructorsRejectBadValues(t *testing.T) {
	tests := []struct {
		name         string
		newTransform func(string) (rule.Transform, error)
		value        string
	}{
		{name: "drop path", newTransform: newDrop, value: "7|x"},
		{name: "drop empty", newTransform: newDrop, value: ""},
		{name: "drop-entries without condition", newTransform: newDropEntries, value: "field=2"},
		{name: "drop-entries short marker", newTransform: newDropEntries, value: "field=2;contains=ad"},
		{name: "drop-entries bad field path", newTransform: newDropEntries, value: "field=2.x;contains=/pagead/adview"},
		{name: "drop-entries unknown option", newTransform: newDropEntries, value: "field=2;has=1;size=3"},
		{name: "prune-items missing types", newTransform: newPruneItems, value: "element=10;type=20.1"},
		{name: "prune-items short marker", newTransform: newPruneItems, value: "element=10;type=20.1;types=900;contains=ad"},
		{name: "prune-items bad element", newTransform: newPruneItems, value: "element=0;type=1;types=2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.newTransform(tt.value); err == nil {
				t.Errorf("%q accepted, want an error", tt.value)
			}
		})
	}
}

func TestApplyFailsOnNonProtobuf(t *testing.T) {
	body := []byte("<html>/pagead/adview</html>")
	if _, err := applyTransform(t, newDropEntries, "field=2;contains=/pagead/adview", body); err == nil {
		t.Error("drop-entries on HTML succeeded, want an error so the engine forwards the original")
	}
}
