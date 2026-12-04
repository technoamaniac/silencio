package jsonbody

import "testing"

func TestPrune(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		body        string
		want        string
		wantRemoved int
	}{
		{
			name:        "keys anywhere",
			value:       "keys=ads|promo",
			body:        `{"ads":[1],"feed":{"promo":true,"title":"<b>"},"n":12345678901234567890}`,
			want:        `{"feed":{"title":"<b>"},"n":12345678901234567890}`,
			wantRemoved: 2,
		},
		{
			name:        "single-key items and wrapped items",
			value:       "items=adSlot;wrappers=item.content",
			body:        `{"list":[{"adSlot":{}},{"video":1},{"item":{"content":{"adSlot":{}}}},{"item":{"content":{"video":2}}}]}`,
			want:        `{"list":[{"video":1},{"item":{"content":{"video":2}}}]}`,
			wantRemoved: 2,
		},
		{
			name:        "multi-key object with an item key is kept",
			value:       "items=adSlot",
			body:        `[{"adSlot":{},"video":1}]`,
			wantRemoved: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr, err := newPrune(tt.value)
			if err != nil {
				t.Fatal(err)
			}

			got, err := tr.Apply(t.Context(), nil, []byte(tt.body))
			if err != nil {
				t.Fatal(err)
			}

			if got.Removed != tt.wantRemoved || string(got.Body) != tt.want {
				t.Errorf("json-prune %s = (%s, %d), want (%s, %d)", tt.value, got.Body, got.Removed, tt.want, tt.wantRemoved)
			}
		})
	}
}

func TestPruneRejects(t *testing.T) {
	for _, value := range []string{"", "wrappers=a.b", "keys=a;size=1"} {
		if _, err := newPrune(value); err == nil {
			t.Errorf("newPrune(%q) accepted, want an error", value)
		}
	}

	tr, err := newPrune("keys=a")
	if err != nil {
		t.Fatal(err)
	}

	for _, body := range []string{"not json", `{"a":1}` + "\n" + `{"b":2}`, `{"a":1} trailing`} {
		if _, err := tr.Apply(t.Context(), nil, []byte(body)); err == nil {
			t.Errorf("Apply(%q) succeeded, want an error rather than losing what follows the first value", body)
		}
	}
}
