package iprange

import (
	"net/http/httptest"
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
				if !set.HasAddr(netip.MustParseAddr(addr)) {
					t.Errorf("Parse(%q).HasAddr(%s) = false, want true", tt.value, addr)
				}
			}

			for _, addr := range tt.out {
				if set.HasAddr(netip.MustParseAddr(addr)) {
					t.Errorf("Parse(%q).HasAddr(%s) = true, want false", tt.value, addr)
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
		if got := Local().HasAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Local().HasAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestSetUnmarshalText(t *testing.T) {
	var s Set
	if err := s.UnmarshalText([]byte("10.0.0.0/8, 192.0.2.1")); err != nil || len(s) != 2 || !s.HasAddr(netip.MustParseAddr("10.1.2.3")) {
		t.Errorf("UnmarshalText(valid) = %v, %v, want two ranges", s, err)
	}

	if err := s.UnmarshalText([]byte("example.com")); err == nil {
		t.Error("UnmarshalText(name) succeeded, want an error")
	}
}

func TestSetClientAddr(t *testing.T) {
	proxies := Set{netip.MustParsePrefix("172.20.20.0/24")}
	for _, tc := range []struct{ name, remote, forwarded, want string }{
		{"no proxy", "203.0.113.9:1111", "", "203.0.113.9"},
		{"header from a stranger is ignored", "203.0.113.9:1111", "198.51.100.1", "203.0.113.9"},
		{"header from the proxy is believed", "172.20.20.100:1111", "198.51.100.1", "198.51.100.1"},
		{"spoofed first hop is skipped", "172.20.20.100:1111", "1.2.3.4, 198.51.100.1", "198.51.100.1"},
		{"chain of proxies", "172.20.20.100:1111", "198.51.100.1, 172.20.20.7", "198.51.100.1"},
		{"garbage falls back to the proxy", "172.20.20.100:1111", "not-an-ip", "172.20.20.100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remote
			if tc.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tc.forwarded)
			}

			if got := proxies.ClientAddr(req); got.String() != tc.want {
				t.Errorf("ClientAddr() = %s, want %s", got, tc.want)
			}
		})
	}
}
