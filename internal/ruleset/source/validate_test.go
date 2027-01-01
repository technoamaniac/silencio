package source

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
	"github.com/technoamaniac/silencio/internal/transform/jsonbody"
)

func TestValidate(t *testing.T) {
	registry := transform.NewRegistry()
	jsonbody.Register(registry)
	loader := ruleset.NewLoader(registry)

	dir := t.TempDir()
	for name, text := range map[string]string{
		"good/a.txt":     "||ads.example.com^\n||www.example.com/api/$json-prune=keys=ads\n",
		"good/b.txt":     "||tracker.example.net^\n",
		"skips/a.txt":    "||ads.example.com^\nexample.com##.ad\n",
		"broken/a.txt":   "||ads.example.com^$json-prune=[\n",
		"empty/notes.md": "not a ruleset",
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tt := range []struct {
		name    string
		paths   []string
		wantErr bool
		want    []string // Lines the output must hold.
	}{
		{"directory", []string{"good"}, false, []string{"2 files, 3 rules, 0 problems"}},
		{"file", []string{"good/b.txt"}, false, []string{"1 file, 1 rule, 0 problems"}},
		{"skipped line", []string{"skips"}, true, []string{`a.txt: line 2 "example.com##.ad": skipped: unsupported: cosmetic and scriptlet rules`, "1 file, 1 rule, 1 problem"}},
		{"invalid rule", []string{"broken"}, true, []string{`a.txt: line 1 "||ads.example.com^$json-prune=[": `, "1 file, 0 rules, 1 problem"}},
		{"no rulesets", []string{"empty"}, false, []string{"0 files, 0 rules, 0 problems"}},
		{"missing", []string{"missing"}, true, []string{"no such file"}},
		{"several", []string{"good", "broken"}, true, []string{"3 files, 3 rules, 1 problem"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var paths []string
			for _, path := range tt.paths {
				paths = append(paths, filepath.Join(dir, path))
			}

			var out bytes.Buffer
			err := Validate(&out, loader, paths...)
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate(%v) = %v, want an error %v", tt.paths, err, tt.wantErr)
			}

			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("Validate(%v) wrote %q, want it to hold %q", tt.paths, out.String(), want)
				}
			}
		})
	}
}
