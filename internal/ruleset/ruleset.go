// Package ruleset parses adblock-style filter lists into rules, including silencio's body-editing modifiers.
package ruleset

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/transform"
)

// errUnsupported marks valid filter syntax silencio doesn't implement; such lines are skipped and reported, as ad blockers do.
var errUnsupported = errors.New("unsupported")

// Ruleset is one filter list: its rules, the hosts they anchor to, and the lines it skipped.
type Ruleset struct {
	Name    string
	Source  string // The Name of the RulesetSource it came from; empty when parsed directly.
	Key     string // The file name without its extension, which ties a loaded ruleset to the remote ruleset it came from.
	Rules   []rule.Rule
	Domains *domains.Set // Hosts anchored by blocking and rewrite rules, which the network resolver must forward to silencio.
	Skipped []Skipped
}

// Skipped is a line that uses syntax silencio doesn't support.
type Skipped struct {
	Line   int
	Text   string
	Reason string
}

// Loader parses rulesets, building body-editing modifiers from a transform registry.
type Loader struct {
	transforms *transform.Registry
	untrusted  bool // Skips body-editing rules, which may change what a site shows.
}

// NewLoader returns a Loader that builds body-editing modifiers from the given registry.
func NewLoader(transforms *transform.Registry) *Loader {
	return &Loader{transforms: transforms}
}

// Untrusted returns a Loader that skips and reports body-editing rules, for rulesets from sources not trusted to change what sites show, as uBlock Origin and AdGuard allow $replace only in trusted lists.
func (l *Loader) Untrusted() *Loader {
	untrusted := *l
	untrusted.untrusted = true

	return &untrusted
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
			rs.Skipped = append(rs.Skipped, Skipped{Line: lineNumber, Text: line, Reason: err.Error()})
		case err != nil:
			return nil, fmt.Errorf("line %d %q: %w", lineNumber, line, err)
		default:
			rs.Rules = append(rs.Rules, parsed)
			// Exceptions never add a host: they exist to leave traffic alone.
			if parsed.Host != "" && parsed.Action != rule.Allow {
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

	return rs, nil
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
			case "redirect":
				if value != "nooptext" {
					return rule.Rule{}, fmt.Errorf("%w: $redirect=%s (only nooptext)", errUnsupported, value)
				}

				redirect = true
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
	case isException && (r.Transform != nil || redirect):
		return rule.Rule{}, fmt.Errorf("%w: exceptions with $redirect or body-editing modifiers", errUnsupported)
	case r.Transform != nil && redirect:
		return rule.Rule{}, errors.New("$redirect can't be combined with a body-editing modifier")
	case r.Transform != nil:
		r.Action = rule.Rewrite
	case redirect:
		r.Action = rule.Block
	}

	host, ended := anchoredHost(pattern)
	r.Host = host
	if ended {
		r.Match.Host = host
	}

	if _, ok := domains.Registrable(r.Host); r.Host != "" && !ok && r.Action != rule.Allow {
		return rule.Rule{}, fmt.Errorf("%w: ||%s is a public suffix, so silencio would decrypt every site under it", errUnsupported, r.Host)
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

	// Checked last, so a misused modifier still fails the load wherever it comes from.
	if l.untrusted && r.Transform != nil {
		return rule.Rule{}, fmt.Errorf("%w: body-editing modifiers outside local and trusted remote rulesets", errUnsupported)
	}

	return r, nil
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
