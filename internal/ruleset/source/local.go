package source

import (
	"fmt"
	"io"
	"os"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// LocalRuleset is the RulesetSource of the *.txt files in a directory.
type LocalRuleset struct {
	Path string
}

// Name returns LocalName.
func (l LocalRuleset) Name() string { return LocalName }

// Load parses every *.txt file in the directory, each named after its file unless it has a "! Title:" line.
func (l LocalRuleset) Load(loader *ruleset.Loader, _ *domains.BlocklistBuilder) ([]*ruleset.Ruleset, error) {
	files, err := rulesetFiles(l.Path)
	if err != nil {
		return nil, err
	}

	return loadFiles(files, LocalName, func(key string) string { return key }, loader.LoadFileAs)
}

// Fingerprint writes the name, size and contents of each *.txt file in the directory, as CoreDNS's reload plugin hashes its Corefile, so an edit is noticed even within the same second.
func (l LocalRuleset) Fingerprint(w io.Writer) error {
	return fingerprintDir(w, l.Path, func(w io.Writer, file string) error {
		f, err := os.Open(file)
		if err != nil {
			return err
		}

		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}

		fmt.Fprintf(w, "%s\x00%d\x00", file, info.Size())
		_, err = io.Copy(w, f)

		return err
	})
}
