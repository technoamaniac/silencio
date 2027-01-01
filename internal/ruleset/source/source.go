// Package source supplies rulesets from where they are kept: local files and remote URLs, each a strategy the library loads through.
package source

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/technoamaniac/silencio/internal/ruleset"
)

// The names of the sources, which the web UI shows to everyone.
const (
	LocalName  = "local"
	RemoteName = "remote"
)

// RulesetSource is where rulesets come from, so a new origin needs no change to the library.
type RulesetSource interface {
	// Name says where the rulesets come from, such as LocalName.
	Name() string

	// Load parses the source's rulesets as they are now.
	Load(loader *ruleset.Loader) ([]*ruleset.Ruleset, error)

	// Files returns the files Load would read now, so a change to them can be noticed.
	Files() ([]string, error)
}

// loadDir parses every *.txt file in dir with loaderFor(file name without extension), each named name(that file name) unless it has a "! Title:" line, and marks it with source and that file name as its Key.
func loadDir(dir, source string, name func(base string) string, loaderFor func(base string) *ruleset.Loader) ([]*ruleset.Ruleset, error) {
	files, err := rulesetFiles(dir)
	if err != nil {
		return nil, err
	}

	rulesets := make([]*ruleset.Ruleset, 0, len(files))
	for _, file := range files {
		base := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		rs, err := loaderFor(base).LoadFileAs(file, name(base))
		if err != nil {
			return nil, fmt.Errorf("loading ruleset: %w", err)
		}

		rs.Source, rs.Key = source, base
		rulesets = append(rulesets, rs)
	}

	return rulesets, nil
}

// rulesetFiles returns the *.txt files in dir, sorted.
func rulesetFiles(dir string) ([]string, error) {
	return filepath.Glob(filepath.Join(dir, "*.txt"))
}
