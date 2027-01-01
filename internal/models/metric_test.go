package models

import (
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestSplitRuleKey(t *testing.T) {
	tests := []struct{ key, ruleset, text string }{
		{RuleKey("Ads", "||ads.example.com^"), "Ads", "||ads.example.com^"},
		{RuleKey("", "||ads.example.com^"), "", "||ads.example.com^"},
		{"||ads.example.com^", "", "||ads.example.com^"},
	}
	for _, tt := range tests {
		if ruleset, text := SplitRuleKey(tt.key); ruleset != tt.ruleset || text != tt.text {
			t.Errorf("SplitRuleKey(%q) = %q, %q, want %q, %q", tt.key, ruleset, text, tt.ruleset, tt.text)
		}
	}
}

func TestMetricValidate(t *testing.T) {
	tests := []struct {
		name   string
		metric Metric
		ok     bool
	}{
		{"count", Metric{Hour: 100, Name: "blocked", Value: 1}, true},
		{"count with a key", Metric{Hour: 100, Name: "host_blocked", Key: "ads.example.com", Value: 1}, true},
		{"without a name", Metric{Hour: 100, Value: 1}, false},
		{"negative hour", Metric{Hour: -1, Name: "blocked"}, false},
		{"negative value", Metric{Hour: 100, Name: "blocked", Value: -1}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.metric.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("%+v.Validate() = %v, want ok = %v", tt.metric, err, tt.ok)
			}

			if err != nil && fault.KindOf(err) != fault.Invalid {
				t.Errorf("%+v.Validate() has kind %v, want invalid", tt.metric, fault.KindOf(err))
			}
		})
	}
}
