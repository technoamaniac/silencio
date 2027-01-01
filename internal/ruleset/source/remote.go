package source

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// RemoteRuleset is the RulesetSource of the host lists downloaded into a directory, which the remote rulesets downloader keeps up to date; their hosts are blocked at DNS and never decrypted.
type RemoteRuleset struct {
	Path string
	Keys []string // The order to load the lists in, by key, as their URLs are listed, so the first are kept when they fill the blocklist; others load after them, by name.
}

// Name returns RemoteName.
func (r RemoteRuleset) Name() string { return RemoteName }

// Load parses every downloaded host list into hosts, in the order of Keys, each named "Remote ruleset" and the hash in its file name unless it has a title line, since the rest of that name comes from the URL, which may hold an access token.
func (r RemoteRuleset) Load(_ *ruleset.Loader, hosts *domains.BlocklistBuilder) ([]*ruleset.Ruleset, error) {
	files, err := rulesetFiles(r.Path)
	if err != nil {
		return nil, err
	}

	rank := func(file string) int {
		if i := slices.Index(r.Keys, keyOf(file)); i >= 0 {
			return i
		}

		return len(r.Keys)
	}
	slices.SortStableFunc(files, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })

	name := func(key string) string { return "Remote ruleset " + key[strings.LastIndex(key, "-")+1:] }

	return loadFiles(files, RemoteName, name, func(file, name string) (*ruleset.Ruleset, error) {
		hosts.StartList()
		rs, err := ruleset.LoadHostListFile(file, name, hosts.Add)
		if err != nil {
			return nil, err
		}

		hosts.NameList(rs.Name)

		return rs, nil
	})
}

// Fingerprint writes the name, size and modification time of each downloaded host list, since the downloader only ever replaces a whole file and reading lists of millions of hosts on every check would cost seconds.
func (r RemoteRuleset) Fingerprint(w io.Writer) error {
	return fingerprintDir(w, r.Path, func(w io.Writer, file string) error {
		info, err := os.Stat(file)
		if err != nil {
			return err
		}

		fmt.Fprintf(w, "%s\x00%d\x00%d\x00", file, info.Size(), info.ModTime().UnixNano())

		return nil
	})
}
