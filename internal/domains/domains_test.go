package domains

import (
	"cmp"
	"slices"
	"strings"
	"testing"
)

func TestSet(t *testing.T) {
	set := NewSet([]string{"Example.com.", "cdn.example.net", "example.com", "api.example.com", "a.cdn.example.net"})

	if got, want := set.List(), []string{"cdn.example.net", "example.com"}; !slices.Equal(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}

	longest := strings.Repeat("a.", 121) + "example.com"
	tests := []struct {
		name string // When empty, host.
		host string
		want bool
	}{
		{host: "example.com", want: true},
		{host: "api.example.com", want: true},
		{host: "a.cdn.example.net", want: true},
		{host: "example.net", want: false},
		{name: "longest name DNS carries", host: longest, want: true},
		{name: "longest name with a trailing dot", host: longest + ".", want: true},
		{name: "longer than DNS carries", host: "a" + longest, want: false},
	}
	for _, tt := range tests {
		t.Run(cmp.Or(tt.name, tt.host), func(t *testing.T) {
			if got := set.IsIntercepted(tt.host); got != tt.want {
				t.Errorf("IsIntercepted(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestRegistrable(t *testing.T) {
	tests := []struct {
		host   string
		want   string
		wantOK bool
	}{
		{host: "www.example.co.uk", want: "example.co.uk", wantOK: true},
		{host: "Example.COM.", want: "example.com", wantOK: true},
		{host: "a.b.example.com", want: "example.com", wantOK: true},
		{host: "check.silencio.internal", want: "silencio.internal", wantOK: true},
		{host: "co.uk"},
		{host: "com"},
	}
	for _, tt := range tests {
		if got, ok := Registrable(tt.host); got != tt.want && tt.wantOK || ok != tt.wantOK {
			t.Errorf("Registrable(%q) = %q, %v, want %q, %v", tt.host, got, ok, tt.want, tt.wantOK)
		}
	}
}
