package source

import (
	"strings"

	"github.com/technoamaniac/silencio/internal/ruleset"
)

// RemoteRuleset is the RulesetSource of the rulesets downloaded into a directory, which the remote rulesets downloader keeps up to date.
type RemoteRuleset struct {
	Path      string
	IsTrusted func(key string) bool // Whether the ruleset saved under key may edit response bodies; nil trusts none.
}

// Name returns RemoteName.
func (r RemoteRuleset) Name() string { return RemoteName }

// Load parses every downloaded ruleset, each named "Remote ruleset" and the hash in its file name unless it has a "! Title:" line, since the rest of that name comes from the URL, which may hold an access token; only trusted ones keep their body-editing rules.
func (r RemoteRuleset) Load(loader *ruleset.Loader) ([]*ruleset.Ruleset, error) {
	untrusted := loader.Untrusted()
	name := func(base string) string { return "Remote ruleset " + base[strings.LastIndex(base, "-")+1:] }

	return loadDir(r.Path, RemoteName, name, func(base string) *ruleset.Loader {
		if r.IsTrusted != nil && r.IsTrusted(base) {
			return loader
		}

		return untrusted
	})
}

// Files returns the downloaded rulesets' files.
func (r RemoteRuleset) Files() ([]string, error) { return rulesetFiles(r.Path) }
