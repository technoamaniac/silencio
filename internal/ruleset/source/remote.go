package source

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// RemoteRuleset is the RulesetSource of the host lists downloaded into a directory, which the remote rulesets downloader keeps up to date; their hosts are blocked at DNS and never decrypted.
type RemoteRuleset struct {
	Path string
}

// Name returns RemoteName.
func (r RemoteRuleset) Name() string { return RemoteName }

// Load parses every downloaded host list into hosts, each named "Remote ruleset" and the hash in its file name unless it has a title line, since the rest of that name comes from the URL, which may hold an access token.
func (r RemoteRuleset) Load(_ *ruleset.Loader, hosts *domains.BlocklistBuilder) ([]*ruleset.Ruleset, error) {
	name := func(base string) string { return "Remote ruleset " + base[strings.LastIndex(base, "-")+1:] }

	return loadDir(r.Path, RemoteName, name, func(file, name string) (*ruleset.Ruleset, error) {
		list := hosts.NewList()
		rs, err := ruleset.LoadHostListFile(file, name, func(host string, kind domains.Kind) { hosts.Add(list, host, kind) })
		if err != nil {
			return nil, err
		}

		hosts.NameList(list, rs.Name)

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
