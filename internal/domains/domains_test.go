package domains

import (
	"slices"
	"testing"
)

func TestIsSameOrSubdomain(t *testing.T) {
	tests := []struct {
		name         string
		host, domain string
		want         bool
	}{
		{name: "same", host: "example.com", domain: "example.com", want: true},
		{name: "subdomain", host: "api.example.com", domain: "example.com", want: true},
		{name: "case and trailing dot", host: "API.Example.com.", domain: "example.COM", want: true},
		{name: "parent", host: "example.com", domain: "api.example.com", want: false},
		{name: "suffix without dot", host: "notexample.com", domain: "example.com", want: false},
		{name: "domain as label", host: "example.com.evil.test", domain: "example.com", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSameOrSubdomain(tt.host, tt.domain); got != tt.want {
				t.Errorf("IsSameOrSubdomain(%q, %q) = %v, want %v", tt.host, tt.domain, got, tt.want)
			}
		})
	}
}

func TestSet(t *testing.T) {
	set := NewSet([]string{"Example.com.", "cdn.example.net", "example.com", "api.example.com", "a.cdn.example.net"})

	if got, want := set.List(), []string{"cdn.example.net", "example.com"}; !slices.Equal(got, want) {
		t.Errorf("List() = %v, want %v", got, want)
	}

	tests := []struct {
		host string
		want bool
	}{
		{host: "example.com", want: true},
		{host: "api.example.com", want: true},
		{host: "a.cdn.example.net", want: true},
		{host: "example.net", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			if got := set.Contains(tt.host); got != tt.want {
				t.Errorf("Contains(%q) = %v, want %v", tt.host, got, tt.want)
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
