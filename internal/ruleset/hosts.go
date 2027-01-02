package ruleset

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
)

// maxHostLength is the longest name DNS can carry, without its trailing dot, and maxLabelLength its longest label (RFC 1035 §2.3.4).
const (
	maxHostLength  = 253
	maxLabelLength = 63
)

// notAHost is why a line that names no host, such as a path, a modifier or a cosmetic rule, is skipped from a host list.
const notAHost = "not a site: downloaded lists can only block whole sites"

// LoadHostListFile parses the host list at path as LoadHostList does.
func LoadHostListFile(path, name string, add func(host string, kind domains.Kind) bool) (*Ruleset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer f.Close()
	rs, err := LoadHostList(name, f, add)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return rs, nil
}

// LoadHostList parses a list of hosts to block at DNS, calling add for each entry: hosts-file lines and plain domains block that name, "||domain^" blocks it and its subdomains, "@@||domain^" allows them, and every other line is skipped, until add returns false, which leaves the list Dropped; it is named name unless it has a "! Title:" or "# Title:" line.
func LoadHostList(name string, r io.Reader, add func(host string, kind domains.Kind) bool) (*Ruleset, error) {
	rs := &Ruleset{Name: name, Domains: domains.NewSet(nil)}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 1<<20)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if line[0] == '!' || line[0] == '#' || line[0] == '[' {
			if title, ok := strings.CutPrefix(line[1:], " Title:"); ok {
				rs.Name = strings.TrimSpace(title)
			}

			continue
		}

		hosts, kind, reason := parseHostLine(line)
		for _, host := range hosts {
			if !add(host, kind) {
				return &Ruleset{Name: rs.Name, Domains: rs.Domains, Dropped: true}, nil
			}
		}

		rs.Entries += len(hosts)
		if reason != "" {
			rs.skip(Skipped{Line: lineNumber, Text: line, Reason: reason})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return rs, nil
}

// parseHostLine returns the hosts line names and what they do, and why the line, or some of its names, are skipped.
func parseHostLine(line string) ([]string, domains.Kind, string) {
	if rest, ok := strings.CutPrefix(line, "||"); ok {
		return parseDomainRule(rest, domains.BlockSubdomains)
	}

	if rest, ok := strings.CutPrefix(line, "@@||"); ok {
		return parseDomainRule(rest, domains.Allow)
	}

	// A comment starts at a word beginning with "#", so a cosmetic rule such as example.com##.ad is not read as a name.
	fields := strings.Fields(line)
	if comment := slices.IndexFunc(fields, func(field string) bool { return field[0] == '#' }); comment >= 0 {
		fields = fields[:comment]
	}

	switch {
	case len(fields) == 1 && isHost(fields[0]):
		return []string{strings.ToLower(fields[0])}, domains.BlockName, ""
	case len(fields) == 1:
		return nil, 0, notAHost
	}

	addr, err := netip.ParseAddr(fields[0])
	if err != nil {
		return nil, 0, notAHost
	}

	if !addr.IsUnspecified() && !addr.IsLoopback() {
		return nil, 0, "points the site at a real address; only 0.0.0.0, 127.0.0.1, :: and ::1 block it"
	}

	var hosts []string
	reason := ""
	for _, field := range fields[1:] {
		if !isHost(field) {
			reason = fmt.Sprintf("%q is not a site's name", field)

			continue
		}

		hosts = append(hosts, strings.ToLower(field))
	}

	return hosts, domains.BlockName, reason
}

// parseDomainRule reads the rest of a "||domain^" or "@@||domain^" line, which may end in "|" as some lists write them.
func parseDomainRule(rest string, kind domains.Kind) ([]string, domains.Kind, string) {
	host, ok := strings.CutSuffix(strings.TrimSuffix(rest, "|"), "^")
	switch {
	case !ok || !isHost(host):
		return nil, 0, notAHost
	case !isRegistrable(host):
		return nil, 0, fmt.Sprintf("%s is a public suffix, so it would cover every site under it", host)
	}

	return []string{strings.ToLower(host)}, kind, ""
}

// isHost reports whether s is a host name of at least two labels that DNS can carry.
func isHost(s string) bool {
	return len(s) <= maxHostLength && strings.Contains(s, ".") && !strings.HasSuffix(s, ".") && isHostname(s)
}

// isRegistrable reports whether host is not itself a public suffix such as co.uk.
func isRegistrable(host string) bool {
	_, ok := domains.Registrable(host)

	return ok
}
