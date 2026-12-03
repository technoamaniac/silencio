package iprange

import (
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		in, out []string
		wantErr bool
	}{
		{name: "empty", value: " , ", out: []string{"10.0.0.1"}},
		{name: "bare IP is one address", value: "198.51.100.9", in: []string{"198.51.100.9"}, out: []string{"198.51.100.10"}},
		{name: "CIDR with host bits", value: "203.0.113.7/24, 2001:db8::/32", in: []string{"203.0.113.200", "2001:db8:5::1"}, out: []string{"203.0.114.1"}},
		{name: "host name", value: "lan.example.com", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, err := Parse(tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Parse(%q) error = %v, want error %v", tt.value, err, tt.wantErr)
			}

			for _, addr := range tt.in {
				if !set.Contains(netip.MustParseAddr(addr)) {
					t.Errorf("Parse(%q).Contains(%s) = false, want true", tt.value, addr)
				}
			}

			for _, addr := range tt.out {
				if set.Contains(netip.MustParseAddr(addr)) {
					t.Errorf("Parse(%q).Contains(%s) = true, want false", tt.value, addr)
				}
			}
		})
	}
}

func TestLocal(t *testing.T) {
	for addr, want := range map[string]bool{
		"192.168.1.20": true, "10.1.2.3": true, "172.20.0.1": true, "100.100.1.1": true, "127.0.0.1": true, "169.254.1.1": true,
		"::ffff:192.168.1.20": true, "::1": true, "fd00::1": true, "fe80::1": true,
		"203.0.113.7": false, "172.32.0.1": false, "2001:db8::1": false,
	} {
		if got := Local().Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Local().Contains(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestSetUnmarshalText(t *testing.T) {
	var s Set
	if err := s.UnmarshalText([]byte("10.0.0.0/8, 192.0.2.1")); err != nil || len(s) != 2 || !s.Contains(netip.MustParseAddr("10.1.2.3")) {
		t.Errorf("UnmarshalText(valid) = %v, %v, want two ranges", s, err)
	}

	if err := s.UnmarshalText([]byte("example.com")); err == nil {
		t.Error("UnmarshalText(name) succeeded, want an error")
	}
}
