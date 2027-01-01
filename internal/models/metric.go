package models

import (
	"strings"

	"github.com/technoamaniac/silencio/internal/fault"
)

// The names the counts are saved under; those from MetricHostBlocked on are counted per host, device or rule, under that key.
const (
	MetricBlocked         = "blocked"
	MetricAborted         = "aborted"
	MetricRewritten       = "rewritten"
	MetricAllowed         = "allowed"
	MetricRemoved         = "removed"
	MetricDNSQueries      = "dns_queries"
	MetricDNSDenied       = "dns_denied"   // Sites looked up that a rule blocks outright, counted by their A lookups; also counted in MetricDNSQueries.
	MetricHostBlocked     = "host_blocked" // Requests blocked or aborted and lookups denied, keyed by host, as is MetricDeviceBlocked by device.
	MetricDeviceBlocked   = "device_blocked"
	MetricDeviceRewritten = "device_rewritten"
	MetricRuleHits        = "rule_hits"    // Requests a blocking rule or exception decided, lookups it denied, or responses a rewrite rule ran on, keyed by RuleKey.
	MetricRuleRemoved     = "rule_removed" // Items a rewrite rule removed, keyed by RuleKey.
)

// Metric is a count for one hour, where Hour is Unix time divided by 3600; Key tells apart what is counted within a Name, such as a host, and is empty for a Name that has none.
type Metric struct {
	Hour  int64
	Name  string
	Key   string
	Value int64
}

// Validate returns a fault.Invalid error unless the metric has a name and no negative hour or value.
func (m *Metric) Validate() error {
	if m.Name == "" || m.Hour < 0 || m.Value < 0 {
		return fault.Errorf(fault.Invalid, "metric %+v needs a name and no negative hour or value", m)
	}

	return nil
}

// RuleKey returns the Key a rule's counts are saved under: its ruleset's name and its text, on separate lines, since a rule is one line.
func RuleKey(ruleset, text string) string {
	return ruleset + "\n" + text
}

// SplitRuleKey returns the ruleset's name and the rule's text that RuleKey joined.
func SplitRuleKey(key string) (ruleset, text string) {
	i := strings.LastIndexByte(key, '\n')

	return key[:max(i, 0)], key[i+1:]
}
