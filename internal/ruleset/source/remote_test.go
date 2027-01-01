package source

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

func TestRemoteRulesetLoad(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"secret-token-1a2b3c4d.txt": "||tracker.example.net^\n||tracker.example.net/path\n",
		"titled-5e6f7a8b.txt":       "# Title: Shared list\n0.0.0.0 other.example.org\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hosts := domains.NewBlocklistBuilder()
	// The list whose URL comes first loads first, and one no URL names loads after.
	loaded, err := RemoteRuleset{Path: dir, Keys: []string{"titled-5e6f7a8b", "gone-00000000"}}.Load(ruleset.NewLoader(nil), hosts)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, rs := range loaded {
		got = append(got, rs.Name+" ("+rs.Source+", "+rs.Key+")")
		if len(rs.Rules) != 0 || rs.Entries != 1 {
			t.Errorf("Load() ruleset %s = %d rules, %d entries, want no rules and 1 entry", rs.Key, len(rs.Rules), rs.Entries)
		}
	}

	want := []string{"Shared list (remote, titled-5e6f7a8b)", "Remote ruleset 1a2b3c4d (remote, secret-token-1a2b3c4d)"}
	if !slices.Equal(got, want) {
		t.Errorf("Load() = %q, want %q", got, want)
	}

	blocklist := hosts.Build()
	for host, list := range map[string]string{"a.tracker.example.net": "Remote ruleset 1a2b3c4d", "other.example.org": "Shared list"} {
		if entry, ok := blocklist.Find(host); !ok || entry.List != list {
			t.Errorf("Find(%q) after Load() = %+v, %v, want listed by %q", host, entry, ok, list)
		}
	}
}
