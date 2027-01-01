// Package source supplies rulesets from where they are kept: local files and remote URLs, each a strategy the library loads through.
package source

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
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

	// Load parses the source's rulesets as they are now, adding the entries of host lists to hosts.
	Load(loader *ruleset.Loader, hosts *domains.BlocklistBuilder) ([]*ruleset.Ruleset, error)

	// Fingerprint writes what identifies the files Load would read now, so a change to them can be noticed, stopping at the first error.
	Fingerprint(w io.Writer) error
}

// loadFiles parses files with load, in order, each named name(its key) unless it has a title line, and marks it with source and that key.
func loadFiles(files []string, source string, name func(key string) string, load func(file, name string) (*ruleset.Ruleset, error)) ([]*ruleset.Ruleset, error) {
	rulesets := make([]*ruleset.Ruleset, 0, len(files))
	for _, file := range files {
		base := keyOf(file)
		rs, err := load(file, name(base))
		if err != nil {
			return nil, fmt.Errorf("loading ruleset: %w", err)
		}

		rs.Source, rs.Key = source, base
		rulesets = append(rulesets, rs)
	}

	return rulesets, nil
}

// fingerprintDir writes each *.txt file in dir to w with stamp.
func fingerprintDir(w io.Writer, dir string, stamp func(w io.Writer, file string) error) error {
	files, err := rulesetFiles(dir)
	if err != nil {
		return err
	}

	for _, file := range files {
		if err := stamp(w, file); err != nil {
			return err
		}
	}

	return nil
}

// rulesetFiles returns the *.txt files in dir, sorted.
func rulesetFiles(dir string) ([]string, error) {
	return filepath.Glob(filepath.Join(dir, "*.txt"))
}

// keyOf returns a ruleset file's key: its name without the extension.
func keyOf(file string) string {
	return strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
}
