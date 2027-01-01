package source

import "github.com/technoamaniac/silencio/internal/ruleset"

// LocalRuleset is the RulesetSource of the *.txt files in a directory.
type LocalRuleset struct {
	Path string
}

// Name returns LocalName.
func (l LocalRuleset) Name() string { return LocalName }

// Load parses every *.txt file in the directory, each named after its file unless it has a "! Title:" line.
func (l LocalRuleset) Load(loader *ruleset.Loader) ([]*ruleset.Ruleset, error) {
	return loadDir(l.Path, LocalName, func(base string) string { return base }, func(string) *ruleset.Loader { return loader })
}

// Files returns the *.txt files in the directory.
func (l LocalRuleset) Files() ([]string, error) { return rulesetFiles(l.Path) }
