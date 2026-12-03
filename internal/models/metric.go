package models

import "github.com/technoamaniac/silencio/internal/fault"

// The names the counts are saved under; those from MetricHostBlocked on are counted per host or per device, under that key.
const (
	MetricBlocked         = "blocked"
	MetricAborted         = "aborted"
	MetricRewritten       = "rewritten"
	MetricAllowed         = "allowed"
	MetricRemoved         = "removed"
	MetricDNSQueries      = "dns_queries"
	MetricHostBlocked     = "host_blocked"
	MetricDeviceBlocked   = "device_blocked"
	MetricDeviceRewritten = "device_rewritten"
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
