package ruleset

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/limits"
)

func TestLoadHostList(t *testing.T) {
	const list = `# Title: Example hosts
# A comment
! Another comment
[Adblock 2.0]

0.0.0.0 ads.example.com
127.0.0.1	Tracker.Example.com # trailing comment
:: ads6.example.com
::1 a.example.net b.example.net
0.0.0.0 cdn.example.net #comment
127.0.0.1 localhost
192.0.2.1 real.example.com
plain.example.org
||sub.example.org^
||end.example.org^|
@@||ok.example.org^
@@||anchored.example.org^|

||path.example.org/ads
||modifier.example.org^$third-party
@@||modifier.example.org^$important
||redirect.example.org^$dnsrewrite=192.0.2.1
example.org##.banner
/ads[0-9]+/
||co.uk^
@@||co.uk^
0.0.0.0 0.0.0.0
notahost
`

	type added struct {
		host string
		kind domains.Kind
	}
	var got []added
	rs, err := LoadHostList("remote", strings.NewReader(list), func(host string, kind domains.Kind) bool {
		got = append(got, added{host, kind})

		return true
	})
	if err != nil {
		t.Fatal(err)
	}

	want := []added{
		{"ads.example.com", domains.BlockName},
		{"tracker.example.com", domains.BlockName},
		{"ads6.example.com", domains.BlockName},
		{"a.example.net", domains.BlockName},
		{"b.example.net", domains.BlockName},
		{"cdn.example.net", domains.BlockName},
		{"plain.example.org", domains.BlockName},
		{"sub.example.org", domains.BlockSubdomains},
		{"end.example.org", domains.BlockSubdomains},
		{"ok.example.org", domains.Allow},
		{"anchored.example.org", domains.Allow},
	}
	if !slices.Equal(got, want) {
		t.Errorf("LoadHostList() added %v, want %v", got, want)
	}

	var skipped []int
	for _, line := range rs.Skipped {
		skipped = append(skipped, line.Line)
	}

	if wantSkipped := []int{11, 12, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28}; !slices.Equal(skipped, wantSkipped) {
		t.Errorf("LoadHostList() skipped lines %v, want %v", skipped, wantSkipped)
	}

	if rs.Name != "Example hosts" || rs.Entries != len(want) || rs.SkippedCount != len(skipped) || len(rs.Rules) != 0 || rs.Domains.Len() != 0 {
		t.Errorf("LoadHostList() = name %q, %d entries, %d skipped, %d rules, %d domains, want %q, %d, %d, no rules and no domains", rs.Name, rs.Entries, rs.SkippedCount, len(rs.Rules), rs.Domains.Len(), "Example hosts", len(want), len(skipped))
	}

	var long strings.Builder
	for i := range limits.SkippedLines + 50 {
		fmt.Fprintf(&long, "||example.com/ad%d\n", i)
	}

	rs, err = LoadHostList("remote", strings.NewReader(long.String()), func(string, domains.Kind) bool { return true })
	if err != nil {
		t.Fatal(err)
	}

	if len(rs.Skipped) != limits.SkippedLines || rs.SkippedCount != limits.SkippedLines+50 {
		t.Errorf("LoadHostList() kept %d skipped lines of %d, want %d of %d", len(rs.Skipped), rs.SkippedCount, limits.SkippedLines, limits.SkippedLines+50)
	}

	// A refused entry stops the read and leaves the whole list out.
	calls := 0
	rs, err = LoadHostList("remote", strings.NewReader(list), func(string, domains.Kind) bool {
		calls++

		return calls < 3
	})
	if err != nil || !rs.Dropped || rs.Entries != 0 || rs.SkippedCount != 0 || calls != 3 || rs.Name != "Example hosts" {
		t.Errorf("LoadHostList() with its third entry refused = %+v, %v after %d calls, want Example hosts Dropped, with no entries or skipped lines, after 3", rs, err, calls)
	}
}
