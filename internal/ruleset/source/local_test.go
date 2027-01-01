package source

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/technoamaniac/silencio/internal/ruleset"
)

func TestLocalLoad(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"home.txt": "||ads.example.com^\n", "titled.txt": "! Title: Shared list\n||other.example.org^\n", "notes.md": "ignored"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	source := RulesetSource(LocalRuleset{Path: dir})
	loaded, err := source.Load(ruleset.NewLoader(nil), nil)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("Load() = %d rulesets, %v, want the two *.txt files", len(loaded), err)
	}

	if loaded[0].Name != "home" || loaded[0].Source != LocalName || loaded[0].Key != "home" || loaded[1].Name != "Shared list" || source.Name() != LocalName {
		t.Errorf("Load() = %+v, %+v, want home from a file, then the titled one", loaded[0], loaded[1])
	}
}
