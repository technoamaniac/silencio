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

func TestBlocklist(t *testing.T) {
	b := NewBlocklistBuilder()
	b.max = 7
	lists := []struct {
		name    string
		entries []Entry
		wantAdd bool
	}{
		{"First", []Entry{{Name: "Ads.Example.com.", Kind: BlockName}, {Name: "tracker.example.net", Kind: BlockSubdomains}, {Name: "ok.tracker.example.net", Kind: Allow}}, true},
		{"Second", []Entry{{Name: "ads.example.com", Kind: BlockName}, {Name: "ads.example.com", Kind: BlockSubdomains}, {Name: "example.org", Kind: BlockSubdomains}}, true},
		// The eighth entry doesn't fit, so its whole list is left out, and every list after it.
		{"Too many", []Entry{{Name: "a.example.net", Kind: BlockName}, {Name: "b.example.net", Kind: BlockName}}, false},
		{"After", []Entry{{Name: "c.example.net", Kind: BlockName}}, false},
	}
	for _, l := range lists {
		b.StartList()
		added := true
		for _, e := range l.entries {
			added = b.Add(e.Name, e.Kind)
		}

		if added != l.wantAdd {
			t.Errorf("Add of %s's last entry = %v, want %v", l.name, added, l.wantAdd)
		}

		b.NameList(l.name)
	}

	list := b.Build()

	if got, want := list.Len(), 5; got != want {
		t.Errorf("Len() = %d, want %d, the repeated entry once", got, want)
	}

	tests := []struct {
		host   string
		want   Entry
		wantOK bool
	}{
		{host: "ads.example.com", want: Entry{Name: "ads.example.com", Kind: BlockName, List: "First"}, wantOK: true},
		{host: "ADS.example.com.", want: Entry{Name: "ads.example.com", Kind: BlockName, List: "First"}, wantOK: true},
		{host: "x.ads.example.com", want: Entry{Name: "ads.example.com", Kind: BlockSubdomains, List: "Second"}, wantOK: true},
		{host: "a.b.tracker.example.net", want: Entry{Name: "tracker.example.net", Kind: BlockSubdomains, List: "First"}, wantOK: true},
		{host: "ok.tracker.example.net", want: Entry{Name: "ok.tracker.example.net", Kind: Allow, List: "First"}, wantOK: true},
		{host: "a.ok.tracker.example.net", want: Entry{Name: "ok.tracker.example.net", Kind: Allow, List: "First"}, wantOK: true},
		{host: "example.org", want: Entry{Name: "example.org", Kind: BlockSubdomains, List: "Second"}, wantOK: true},
		{host: "example.com"},
		{host: "a.example.net"},
		{host: "c.example.net"},
		{host: "ads.example.community"},
		{host: strings.Repeat("a.", 127) + "example.org"},
	}
	for _, tt := range tests {
		if got, ok := list.Find(tt.host); got != tt.want || ok != tt.wantOK {
			t.Errorf("Find(%q) = %+v, %v, want %+v, %v", tt.host, got, ok, tt.want, tt.wantOK)
		}
	}

	if _, ok := (*Blocklist)(nil).Find("ads.example.com"); ok {
		t.Error("nil Blocklist Find(ads.example.com) = true, want false")
	}
}
