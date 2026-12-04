package ruleset

import (
	"regexp"
	"strings"
)

// compilePattern turns an adblock URL pattern into a case-insensitive regular expression over full request URLs.
func compilePattern(pattern string) (*regexp.Regexp, error) {
	var re strings.Builder
	re.WriteString("(?i)")
	switch {
	case strings.HasPrefix(pattern, "||"):
		re.WriteString(`^[a-z][a-z0-9+.-]*://(?:[^/?#]*\.)?`)
		pattern = pattern[2:]
	case strings.HasPrefix(pattern, "|"):
		re.WriteString("^")
		pattern = pattern[1:]
	}

	pattern, anchoredEnd := strings.CutSuffix(pattern, "|")
	for _, c := range pattern {
		switch c {
		case '*':
			re.WriteString(".*")
		case '^':
			re.WriteString(`(?:[^0-9a-z_\-.%]|$)`)
		default:
			re.WriteString(regexp.QuoteMeta(string(c)))
		}
	}

	if anchoredEnd {
		re.WriteString("$")
	}

	return regexp.Compile(re.String())
}

// anchoredHost returns the host a "||host" pattern names, or "" when the pattern has no plain host, and whether a separator ends it, so the pattern can't match longer host names such as example.community for ||example.com.
func anchoredHost(pattern string) (string, bool) {
	rest, ok := strings.CutPrefix(pattern, "||")
	if !ok {
		return "", false
	}

	host, ended := rest, false
	if end := strings.IndexAny(rest, "/^|:?*"); end >= 0 {
		if rest[end] == '*' {
			return "", false
		}

		host, ended = rest[:end], true
	}

	host = strings.ToLower(host)
	if !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return "", false
	}

	return host, ended
}
