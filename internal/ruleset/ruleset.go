// Package ruleset parses adblock-style filter lists into rules, including silencio's body-editing modifiers.
package ruleset

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// errUnsupported marks valid filter syntax silencio doesn't implement; such lines are skipped and reported, as ad blockers do.
var errUnsupported = errors.New("unsupported")

// Ruleset is one filter list: its rules, the hosts they anchor to, and the lines it skipped.
type Ruleset struct {
	Name         string
	Source       string // The Name of the RulesetSource it came from; empty when parsed directly.
	Key          string // The file name without its extension, which ties a loaded ruleset to the remote ruleset it came from.
	Rules        []rule.Rule
	Domains      *domains.Set // Hosts anchored by blocking and rewrite rules, which the network resolver must forward to silencio.
	Entries      int          // Hosts a host list blocks or allows at DNS, which go to a domains.Blocklist instead of Rules.
	Dropped      bool         // A host list left out whole, as its add refused an entry.
	Skipped      []Skipped    // The first limits.SkippedLines lines skipped.
	SkippedCount int          // Every line skipped.
}

// Skipped is a line that uses syntax silencio doesn't support.
type Skipped struct {
	Line   int
	Text   string
	Reason string
}

// Loader parses rulesets, building body-editing modifiers from a transform registry; it parses at most limits.LocalRules rules in all, so each load of a set of rulesets takes a new one.
type Loader struct {
	transforms *transform.Registry
	rules      int // Rules in the rulesets loaded so far.
	maxRules   int // limits.LocalRules, lower in tests.
}

// NewLoader returns a Loader that builds body-editing modifiers from the given registry.
func NewLoader(transforms *transform.Registry) *Loader {
	return &Loader{transforms: transforms, maxRules: limits.LocalRules}
}

// LoadFile parses the ruleset at path, named after the file unless it has a "! Title:" line.
func (l *Loader) LoadFile(path string) (*Ruleset, error) {
	return l.LoadFileAs(path, strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
}

// LoadFileAs parses the ruleset at path, named name unless it has a "! Title:" line.
func (l *Loader) LoadFileAs(path, name string) (*Ruleset, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer f.Close()
	rs, err := l.Load(name, f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return rs, nil
}

// Load parses a ruleset, failing on misused silencio modifiers and skipping syntax silencio doesn't support.
func (l *Loader) Load(name string, r io.Reader) (*Ruleset, error) {
	rs := &Ruleset{Name: name}
	var hosts []string
	scanner := bufio.NewScanner(r)
	scanner.Buffer(nil, 1<<20)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if title, ok := strings.CutPrefix(line, "! Title:"); ok {
			rs.Name = strings.TrimSpace(title)
		}

		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") {
			continue
		}

		parsed, err := l.parseRule(line)
		switch {
		case errors.Is(err, errUnsupported):
			rs.skip(Skipped{Line: lineNumber, Text: line, Reason: err.Error()})
		case err != nil:
			return nil, fmt.Errorf("line %d %q: %w", lineNumber, line, err)
		case l.rules+len(rs.Rules) == l.maxRules:
			return nil, fmt.Errorf("line %d: more than %d rules in all, the most silencio loads", lineNumber, l.maxRules)
		default:
			parsed.Line = lineNumber
			rs.Rules = append(rs.Rules, parsed)
			// Exceptions never add a host, as they exist to leave traffic alone, and neither do redirects, which act at DNS alone.
			if parsed.Host != "" && parsed.Action != rule.Allow && parsed.Action != rule.Redirect {
				hosts = append(hosts, parsed.Host)
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	for i := range rs.Rules {
		rs.Rules[i].Ruleset = rs.Name
	}

	rs.Domains = domains.NewSet(hosts)
	l.rules += len(rs.Rules)

	return rs, nil
}

// skip records a skipped line, keeping the first limits.SkippedLines.
func (rs *Ruleset) skip(line Skipped) {
	rs.SkippedCount++
	if len(rs.Skipped) < limits.SkippedLines {
		rs.Skipped = append(rs.Skipped, line)
	}
}

// parseRule parses one network rule: an optional "@@", a URL pattern, and modifiers after the last unescaped "$".
func (l *Loader) parseRule(text string) (rule.Rule, error) {
	for _, cosmetic := range []string{"##", "#@#", "#?#", "#$#", "#%#"} {
		if strings.Contains(text, cosmetic) {
			return rule.Rule{}, fmt.Errorf("%w: cosmetic and scriptlet rules", errUnsupported)
		}
	}

	r := rule.Rule{Text: text, Action: rule.Abort}
	line, isException := strings.CutPrefix(text, "@@")
	if isException {
		r.Action = rule.Allow
	}

	pattern, options := line, ""
	for i := len(line) - 1; i >= 0; i-- {
		if line[i] == '$' && (i == 0 || line[i-1] != '\\') {
			pattern, options = line[:i], line[i+1:]
			break
		}
	}

	if len(pattern) > 1 && strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		return rule.Rule{}, fmt.Errorf("%w: regular expression rules", errUnsupported)
	}

	redirect := false
	if options != "" {
		for _, option := range splitUnescaped(options, ',') {
			name, value, _ := strings.Cut(option, "=")
			switch name {
			case "method":
				if err := parseMethods(&r.Match, value); err != nil {
					return rule.Rule{}, err
				}
			case "client":
				if err := parseClients(&r.Match, value); err != nil {
					return rule.Rule{}, err
				}
			case "redirect":
				if value != "nooptext" {
					return rule.Rule{}, fmt.Errorf("%w: $redirect=%s (only nooptext)", errUnsupported, value)
				}

				redirect = true
			case "dnsrewrite":
				if r.DNSRewrite != nil {
					return rule.Rule{}, errors.New("$dnsrewrite given twice")
				}

				rewrite, err := parseDNSRewrite(value, isException)
				if err != nil {
					return rule.Rule{}, err
				}

				r.DNSRewrite = rewrite
			default:
				t, err := l.transforms.Build(name, value)
				switch {
				case errors.Is(err, transform.ErrUnknownModifier):
					return rule.Rule{}, fmt.Errorf("%w: $%s", errUnsupported, name)
				case err != nil:
					return rule.Rule{}, err
				case r.Transform != nil:
					return rule.Rule{}, errors.New("only one body-editing modifier per rule")
				}

				r.Transform = t
			}
		}
	}

	switch {
	case r.DNSRewrite != nil && (r.Transform != nil || redirect || len(r.Match.Methods) > 0 || len(r.Match.NotMethods) > 0):
		return rule.Rule{}, errors.New("$dnsrewrite combines with $client alone")
	case isException && (r.Transform != nil || redirect):
		return rule.Rule{}, fmt.Errorf("%w: exceptions with $redirect or body-editing modifiers", errUnsupported)
	case r.Transform != nil && redirect:
		return rule.Rule{}, errors.New("$redirect can't be combined with a body-editing modifier")
	case r.Transform != nil:
		r.Action = rule.Rewrite
	case redirect:
		r.Action = rule.Block
	case r.DNSRewrite != nil && !isException:
		r.Action = rule.Redirect
	}

	host, ended := anchoredHost(pattern)
	r.Host = host
	if ended {
		r.Match.Host = host
		r.HostOnly = strings.EqualFold(pattern, "||"+host+"^")
	}

	if r.DNSRewrite != nil && !r.HostOnly {
		return rule.Rule{}, errors.New("$dnsrewrite rules must be ||host^ alone, as they answer lookups of a host")
	}

	if _, ok := domains.Registrable(r.Host); r.Host != "" && !ok && r.Action != rule.Allow {
		effect := "decrypt"
		if r.Action == rule.Redirect {
			effect = "redirect"
		}

		return rule.Rule{}, fmt.Errorf("%w: ||%s is a public suffix, so silencio would %s every site under it", errUnsupported, r.Host, effect)
	}

	if r.Action == rule.Rewrite && r.Host == "" {
		return rule.Rule{}, errors.New("body-editing rules must start with ||host so they only touch that host")
	}

	if strings.Trim(pattern, "|*^") == "" {
		return rule.Rule{}, fmt.Errorf("%w: a pattern that matches every request", errUnsupported)
	}

	url, err := compilePattern(pattern)
	if err != nil {
		return rule.Rule{}, err
	}

	r.Match.URL = url

	return r, nil
}

// parseDNSRewrite reads "$dnsrewrite=name" or "$dnsrewrite=address", or "$dnsrewrite" alone on an exception, which turns redirects off; response codes and the long form are unsupported.
func parseDNSRewrite(value string, isException bool) (*rule.DNSRewrite, error) {
	switch strings.ToUpper(value) {
	case "":
		if isException {
			return &rule.DNSRewrite{}, nil
		}

		return nil, fmt.Errorf("%w: $dnsrewrite with no answer", errUnsupported)
	case "NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL":
		return nil, fmt.Errorf("%w: $dnsrewrite=%s (only a name or an address)", errUnsupported, value)
	}

	switch {
	case isException:
		return nil, fmt.Errorf("%w: exceptions for one $dnsrewrite answer", errUnsupported)
	case strings.Contains(value, ";"):
		return nil, fmt.Errorf("%w: $dnsrewrite=%s (only a name or an address)", errUnsupported, value)
	}

	if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
		return &rule.DNSRewrite{Addr: addr.Unmap()}, nil
	}

	name := strings.ToLower(strings.TrimSuffix(value, "."))
	if !isHost(name) {
		return nil, fmt.Errorf("invalid $dnsrewrite=%s: use a site's name or an IP address", value)
	}

	return &rule.DNSRewrite{Name: name}, nil
}

// parseMethods reads "$method=get|post" or "$method=~get" into m; mixing plain and negated methods is invalid.
func parseMethods(m *rule.Match, value string) error {
	for _, method := range strings.Split(value, "|") {
		negated, isNegated := strings.CutPrefix(method, "~")
		switch {
		case negated == "":
			return fmt.Errorf("%w: empty method in $method=%s", errUnsupported, value)
		case isNegated:
			m.NotMethods = append(m.NotMethods, strings.ToUpper(negated))
		default:
			m.Methods = append(m.Methods, strings.ToUpper(method))
		}
	}

	if len(m.Methods) > 0 && len(m.NotMethods) > 0 {
		return fmt.Errorf("%w: $method=%s mixes plain and negated methods", errUnsupported, value)
	}

	return nil
}

// parseClients reads "$client=192.0.2.7|192.0.2.0/24|alice-phone" or its negation "$client=~alice-phone" into m; mixing plain and negated clients is invalid.
func parseClients(m *rule.Match, value string) error {
	if !m.Clients.IsEmpty() || !m.NotClients.IsEmpty() {
		return errors.New("$client given twice")
	}

	var listed, negated rule.ClientSet
	for _, entry := range strings.Split(value, "|") {
		set := &listed
		if name, isNegated := strings.CutPrefix(entry, "~"); isNegated {
			entry, set = name, &negated
		}

		if err := addClient(set, entry); err != nil {
			return err
		}
	}

	if !listed.IsEmpty() && !negated.IsEmpty() {
		return fmt.Errorf("%w: $client=%s mixes plain and negated clients", errUnsupported, value)
	}

	m.Clients, m.NotClients = listed, negated

	return nil
}

// addClient adds an IP address, a CIDR range or a hostname to set.
func addClient(set *rule.ClientSet, entry string) error {
	if ranges, err := iprange.Parse(entry); err == nil && len(ranges) > 0 {
		set.Ranges = append(set.Ranges, ranges...)

		return nil
	}

	if !isHostname(entry) {
		return fmt.Errorf("invalid client %q: use an IP address, a CIDR range or a hostname", entry)
	}

	set.Names = append(set.Names, strings.ToLower(strings.TrimSuffix(entry, ".")))

	return nil
}

// isHostname reports whether s is dot-separated labels of letters, digits, hyphens and underscores, none empty, longer than DNS allows or starting or ending with a hyphen, with at least one letter so a mistyped address isn't taken for a name.
func isHostname(s string) bool {
	hasLetter := false
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if label == "" || len(label) > maxLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				hasLetter = true
			case c >= '0' && c <= '9' || c == '-' || c == '_':
			default:
				return false
			}
		}
	}

	return hasLetter
}

// splitUnescaped splits s at each sep not preceded by a backslash and unescapes "\," and "\$".
func splitUnescaped(s string, sep byte) []string {
	var parts []string
	var part strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && (s[i+1] == sep || s[i+1] == '$'):
			part.WriteByte(s[i+1])
			i++
		case s[i] == sep:
			parts = append(parts, part.String())
			part.Reset()
		default:
			part.WriteByte(s[i])
		}
	}

	return append(parts, part.String())
}
