package source

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
	"github.com/technoamaniac/silencio/internal/transform/jsonbody"
)

func TestRemoteRulesetLoadNamesRulesetsWithoutTheirURL(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"secret-token-1a2b3c4d.txt": "||tracker.example.net^\n",
		"titled-5e6f7a8b.txt":       "! Title: Shared list\n||other.example.org^\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	loaded, err := RemoteRuleset{Path: dir}.Load(ruleset.NewLoader(nil))
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, rs := range loaded {
		got = append(got, rs.Name+" ("+rs.Source+", "+rs.Key+")")
	}

	want := []string{"Remote ruleset 1a2b3c4d (remote, secret-token-1a2b3c4d)", "Shared list (remote, titled-5e6f7a8b)"}
	if !slices.Equal(got, want) {
		t.Errorf("Load() = %q, want %q", got, want)
	}
}

func TestRemoteRulesetLoadKeepsBodyEditsOnlyFromTrustedRulesets(t *testing.T) {
	dir := t.TempDir()
	const body = "||www.example.com/api/$json-prune=keys=ads\n||ads.example.com^\n"
	for _, name := range []string{"trusted-1a2b3c4d.txt", "other-5e6f7a8b.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	registry := transform.NewRegistry()
	jsonbody.Register(registry)

	source := RemoteRuleset{Path: dir, IsTrusted: func(key string) bool { return key == "trusted-1a2b3c4d" }}
	loaded, err := source.Load(ruleset.NewLoader(registry))
	if err != nil {
		t.Fatal(err)
	}

	// Rules kept and lines skipped: the untrusted ruleset keeps its blocking rule and skips its body edit.
	want := map[string][2]int{"trusted-1a2b3c4d": {2, 0}, "other-5e6f7a8b": {1, 1}}
	for _, rs := range loaded {
		if got := [2]int{len(rs.Rules), len(rs.Skipped)}; got != want[rs.Key] {
			t.Errorf("ruleset %s = %d rules and %d skipped, want %v", rs.Key, got[0], got[1], want[rs.Key])
		}
	}
}
