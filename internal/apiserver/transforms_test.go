package apiserver

import (
	"path/filepath"
	"testing"

	"github.com/technoamaniac/silencio/internal/ruleset"
)

func TestExampleRulesetsLoadWithBuiltinTransforms(t *testing.T) {
	files, err := filepath.Glob("../../examples/rulesets/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no example rulesets found: %v", err)
	}

	loader := ruleset.NewLoader(builtinTransforms())
	for _, f := range files {
		rs, err := loader.LoadFile(f)
		if err != nil {
			t.Error(err)
			continue
		}

		for _, s := range rs.Skipped {
			t.Errorf("%s:%d skipped %q: %s", f, s.Line, s.Text, s.Reason)
		}
	}
}
