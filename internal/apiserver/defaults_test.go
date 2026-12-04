package apiserver

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/apiserver/config"
)

// writeFile writes content to a file in a temporary directory and returns its path.
func writeFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestWithDefaults(t *testing.T) {
	resolvConf := writeFile(t, "# generated\nsearch example.com\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n")
	tests := []struct {
		name       string
		cfg        config.Config
		resolvConf string
		wantErr    bool
		check      func(t *testing.T, cfg *config.Config)
	}{
		{
			name:       "upstream from resolv.conf and local clients by default",
			cfg:        config.Config{IPv4: netip.MustParseAddr("10.0.0.5"), IPv6: netip.MustParseAddr("2001:db8:1:2::5")},
			resolvConf: resolvConf,
			check: func(t *testing.T, cfg *config.Config) {
				if want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("192.0.2.54:53")}; !slices.Equal(cfg.UpstreamDNS, want) {
					t.Errorf("UpstreamDNS = %v, want %v", cfg.UpstreamDNS, want)
				}

				if want, err := os.Hostname(); err != nil || cfg.CAName != want {
					t.Errorf("CAName = %q, want this host's name %q (%v)", cfg.CAName, want, err)
				}

				for addr, want := range map[string]bool{"192.168.1.20": true, "127.0.0.1": true, "fe80::1": true, "2001:db8:1:2::99": true, "203.0.113.7": false, "2001:db8:9::1": false} {
					if got := cfg.AllowedClients.HasAddr(netip.MustParseAddr(addr)); got != want {
						t.Errorf("AllowedClients.HasAddr(%s) = %v, want %v", addr, got, want)
					}
				}
			},
		},
		{
			name:       "what is set is kept",
			cfg:        config.Config{IPv4: netip.MustParseAddr("10.0.0.5"), CAName: "blackhole", UpstreamDNS: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:53")}},
			resolvConf: "/nonexistent/resolv.conf",
			check: func(t *testing.T, cfg *config.Config) {
				if cfg.CAName != "blackhole" {
					t.Errorf("CAName = %q, want the one set", cfg.CAName)
				}

				if want := []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:53")}; !slices.Equal(cfg.UpstreamDNS, want) {
					t.Errorf("UpstreamDNS = %v, want %v", cfg.UpstreamDNS, want)
				}
			},
		},
		{name: "missing resolv.conf", cfg: config.Config{IPv4: netip.MustParseAddr("10.0.0.5")}, resolvConf: "/nonexistent/resolv.conf", wantErr: true},
		{name: "resolv.conf without servers", cfg: config.Config{IPv4: netip.MustParseAddr("10.0.0.5")}, resolvConf: writeFile(t, "search example.com\n"), wantErr: true},
		{name: "upstream is silencio", cfg: config.Config{IPv4: netip.MustParseAddr("10.0.0.5"), UpstreamDNS: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.5:53")}}, resolvConf: resolvConf, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := withDefaults(&tt.cfg, tt.resolvConf)
			if (err != nil) != tt.wantErr {
				t.Fatalf("withDefaults() = %v, want an error = %v", err, tt.wantErr)
			}

			if tt.check != nil {
				tt.check(t, &tt.cfg)
			}
		})
	}
}

func TestReadNameservers(t *testing.T) {
	got, err := readNameservers(writeFile(t, "# generated\nsearch example.com\nnameserver 192.0.2.53\nnameserver fe80::1%en0\noptions ndots:1\n"))
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"192.0.2.53", "fe80::1%en0"}; !slices.Equal(got, want) {
		t.Errorf("readNameservers = %q, want %q", got, want)
	}
}
