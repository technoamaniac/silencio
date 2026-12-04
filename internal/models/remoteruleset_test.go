package models

import (
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestRemoteRulesetValidate(t *testing.T) {
	tests := []struct {
		name string
		r    RemoteRuleset
		ok   bool
	}{
		{"ruleset", RemoteRuleset{URL: "https://lists.example.com/ads.txt", Key: "ads-1a2b3c4d"}, true},
		{"without URL", RemoteRuleset{Key: "ads-1a2b3c4d"}, false},
		{"without key", RemoteRuleset{URL: "https://lists.example.com/ads.txt"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.r.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("%+v.Validate() = %v, want ok = %v", tt.r, err, tt.ok)
			}

			if err != nil && fault.KindOf(err) != fault.Invalid {
				t.Errorf("%+v.Validate() has kind %v, want invalid", tt.r, fault.KindOf(err))
			}
		})
	}
}
