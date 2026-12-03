package config

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeEnvFile writes content to a .env file in a temporary directory and returns its path.
func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLoadDefaults(t *testing.T) {
	t.Chdir(t.TempDir()) // No .env here, which is fine when SILENCIO_ENV_FILE isn't set.
	if _, err := os.Stat("/etc/resolv.conf"); err != nil {
		t.Skip("this host has no /etc/resolv.conf, the default upstream")
	}

	cfg, err := Load([]string{"SILENCIO_IPV4=192.168.1.2", "HOME=/home/someone"})
	if err != nil {
		t.Fatal(err)
	}

	if cfg.ProxyAddr != ":443" || cfg.DNSAddr != ":53" || cfg.WebAddr != ":8443" || cfg.DataDir != "data" || cfg.EnvFile != "" ||
		len(cfg.UpstreamDNS) == 0 || cfg.LogLevel != slog.LevelInfo || cfg.IPv6.IsValid() {
		t.Errorf("Load defaults = %+v", cfg)
	}
}

func TestLoadEnvFile(t *testing.T) {
	path := writeEnvFile(t, `# silencio settings
SILENCIO_LISTEN_DNS=:1053
export SILENCIO_DATA="/var/lib/silencio"
SILENCIO_UPSTREAM_DNS = '192.0.2.53, 192.0.2.54:5353'
SILENCIO_LOG_LEVEL=debug # for now
SILENCIO_IPV4=10.0.0.5
TZ=Europe/Example
`)
	cfg, err := Load([]string{"SILENCIO_ENV_FILE=" + path, "SILENCIO_LISTEN_DNS=:5353"})
	if err != nil {
		t.Fatal(err)
	}

	if cfg.DNSAddr != ":5353" {
		t.Errorf("DNSAddr = %q, want the environment to win over the file", cfg.DNSAddr)
	}

	if cfg.DataDir != "/var/lib/silencio" || cfg.LogLevel != slog.LevelDebug || cfg.EnvFile != path {
		t.Errorf("DataDir, LogLevel, EnvFile = %q, %v, %q, want them from the file", cfg.DataDir, cfg.LogLevel, cfg.EnvFile)
	}

	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("192.0.2.54:5353")}
	if !slices.Equal(cfg.UpstreamDNS, want) {
		t.Errorf("UpstreamDNS = %v, want %v with port 53 by default", cfg.UpstreamDNS, want)
	}
}

func TestReadNameservers(t *testing.T) {
	path := writeEnvFile(t, "# generated\nsearch example.com\nnameserver 192.0.2.53\nnameserver fe80::1%en0\noptions ndots:1\n")
	got, err := readNameservers(path)
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"192.0.2.53", "fe80::1%en0"}; !slices.Equal(got, want) {
		t.Errorf("readNameservers = %q, want %q", got, want)
	}
}

func TestLoadRejects(t *testing.T) {
	tests := map[string][]string{
		"IPv6 given as IPv4":          {"SILENCIO_IPV4=2001:db8::1"},
		"resolver by name":            {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_UPSTREAM_DNS=dns.example.com"},
		"upstream is silencio":        {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_UPSTREAM_DNS=10.0.0.5"},
		"missing resolv.conf":         {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_UPSTREAM_DNS=/nonexistent/resolv.conf"},
		"resolv.conf without servers": {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_UPSTREAM_DNS=" + writeEnvFile(t, "search example.com\n")},
		"bad log level":               {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_LOG_LEVEL=loud"},
		"IPv4 given as IPv6":          {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_IPV6=10.0.0.6"},
		"misspelled setting":          {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_LISTEN_HTTP=:443"},
		"allowed client by name":      {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_ALLOWED_CLIENTS=lan.example.com"},
		"named env file is missing":   {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_ENV_FILE=/nonexistent/.env"},
		"malformed env file":          {"SILENCIO_IPV4=10.0.0.5", "SILENCIO_ENV_FILE=" + writeEnvFile(t, "SILENCIO_DATA\n")},
		"misspelled key in env file":  {"SILENCIO_ENV_FILE=" + writeEnvFile(t, "SILENCIO_IPV4=10.0.0.5\nSILENCIO_RULSETS=x\n")},
	}
	for name, environ := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(environ); err == nil {
				t.Errorf("Load(%q) succeeded, want an error", environ)
			}
		})
	}
}

func TestExampleEnvFileLoadsAndListsEverySetting(t *testing.T) {
	const example = "../../examples/silencio.env"
	if _, err := Load([]string{"SILENCIO_ENV_FILE=" + example, "SILENCIO_IPV4=10.0.0.5"}); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range settings {
		if s.name != "SILENCIO_ENV_FILE" && !strings.Contains(string(content), "\n"+s.name+"=") {
			t.Errorf("%s doesn't document %s", example, s.name)
		}
	}
}

func TestUsageListsEverySetting(t *testing.T) {
	for _, s := range settings {
		if !strings.Contains(Usage(), s.name+"=") {
			t.Errorf("Usage() doesn't mention %s", s.name)
		}
	}
}

func TestAllowedClients(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		allowed []string
		refused []string
	}{
		{
			name:    "default is local addresses and silencio's IPv6 /64",
			environ: []string{"SILENCIO_IPV4=10.0.0.5", "SILENCIO_IPV6=2001:db8:1:2::5", "SILENCIO_UPSTREAM_DNS=10.0.0.1"},
			allowed: []string{"192.168.1.20", "10.1.2.3", "127.0.0.1", "fe80::1", "fd00::1", "2001:db8:1:2::99"},
			refused: []string{"203.0.113.7", "2001:db8:9::1"},
		},
		{
			name:    "a list replaces the default",
			environ: []string{"SILENCIO_IPV4=10.0.0.5", "SILENCIO_UPSTREAM_DNS=10.0.0.1", "SILENCIO_ALLOWED_CLIENTS=203.0.113.0/24, 198.51.100.9"},
			allowed: []string{"203.0.113.7", "198.51.100.9"},
			refused: []string{"192.168.1.20", "198.51.100.10"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(tt.environ)
			if err != nil {
				t.Fatal(err)
			}

			allows := func(addr string) bool { return cfg.AllowedClients.Contains(netip.MustParseAddr(addr)) }
			for _, addr := range tt.allowed {
				if !allows(addr) {
					t.Errorf("AllowedClients = %v, want it to contain %s", cfg.AllowedClients, addr)
				}
			}

			for _, addr := range tt.refused {
				if allows(addr) {
					t.Errorf("AllowedClients = %v, want it not to contain %s", cfg.AllowedClients, addr)
				}
			}
		})
	}
}
