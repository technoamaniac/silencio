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

// adminHash is a SILENCIO_ADMIN_PASSWORD_HASH setting, which Load only requires to be set.
const adminHash = "SILENCIO_ADMIN_PASSWORD_HASH=pbkdf2-sha256$600000$c2FsdA$a2V5"

func TestLoadDefaults(t *testing.T) {
	t.Chdir(t.TempDir()) // No .env here, which is fine when SILENCIO_ENV_FILE isn't set.
	cfg, err := Load([]string{"HOME=/home/someone", adminHash})
	if err != nil {
		t.Fatal(err)
	}

	if cfg.ProxyAddr != ":443" || cfg.DNSAddr != ":53" || cfg.WebAddr != ":8443" || cfg.DataDir != "data" || cfg.EnvFile != "" ||
		cfg.LogLevel != slog.LevelInfo || cfg.IPv6.IsValid() {
		t.Errorf("Load defaults = %+v", cfg)
	}

	if len(cfg.UpstreamDNS) != 0 || cfg.IPv4.IsValid() || len(cfg.AllowedClients) != 0 {
		t.Errorf("Load left UpstreamDNS, IPv4 and AllowedClients as %v, %v, %v, want them empty for the host to fill in", cfg.UpstreamDNS, cfg.IPv4, cfg.AllowedClients)
	}
}

func TestLoadEnvFile(t *testing.T) {
	path := writeEnvFile(t, `# silencio settings
SILENCIO_LISTEN_DNS=:1053
export SILENCIO_DATA="/var/lib/silencio"
SILENCIO_UPSTREAM_DNS = '192.0.2.53, 192.0.2.54:5353'
SILENCIO_LOG_LEVEL=debug # for now
SILENCIO_IPV4=10.0.0.5
SILENCIO_ALLOWED_CLIENTS=203.0.113.0/24, 198.51.100.9
SILENCIO_ADMIN_PASSWORD_HASH='pbkdf2-sha256$600000$c2FsdA$a2V5'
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

	if want := "pbkdf2-sha256$600000$c2FsdA$a2V5"; cfg.AdminPasswordHash != want {
		t.Errorf("AdminPasswordHash = %q, want %q, single quotes keeping every $", cfg.AdminPasswordHash, want)
	}

	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("192.0.2.54:5353")}
	if !slices.Equal(cfg.UpstreamDNS, want) {
		t.Errorf("UpstreamDNS = %v, want %v with port 53 by default", cfg.UpstreamDNS, want)
	}

	for addr, want := range map[string]bool{"203.0.113.7": true, "198.51.100.9": true, "198.51.100.10": false, "192.168.1.20": false} {
		if got := cfg.AllowedClients.HasAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("AllowedClients.HasAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	tests := map[string][]string{
		"IPv6 given as IPv4":         {"SILENCIO_IPV4=2001:db8::1"},
		"resolver by name":           {"SILENCIO_UPSTREAM_DNS=dns.example.com"},
		"no admin password hash":     {},
		"admin password, not a hash": {"SILENCIO_ADMIN_PASSWORD=Correct-Horse-9", adminHash},
		"bad log level":              {"SILENCIO_LOG_LEVEL=loud"},
		"IPv4 given as IPv6":         {"SILENCIO_IPV6=10.0.0.6"},
		"misspelled setting":         {"SILENCIO_LISTEN_HTTP=:443"},
		"allowed client by name":     {"SILENCIO_ALLOWED_CLIENTS=lan.example.com"},
		"named env file is missing":  {"SILENCIO_ENV_FILE=/nonexistent/.env"},
		"malformed env file":         {"SILENCIO_ENV_FILE=" + writeEnvFile(t, "SILENCIO_DATA\n")},
		"misspelled key in env file": {"SILENCIO_ENV_FILE=" + writeEnvFile(t, "SILENCIO_IPV4=10.0.0.5\nSILENCIO_RULSETS=x\n")},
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
	const example = "../../../examples/silencio.env"
	if _, err := Load([]string{"SILENCIO_ENV_FILE=" + example, adminHash}); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range settings() {
		if s.name != "SILENCIO_ENV_FILE" && !strings.Contains(string(content), "\n"+s.name+"=") {
			t.Errorf("%s doesn't document %s", example, s.name)
		}
	}
}

func TestUsageListsEverySetting(t *testing.T) {
	for _, s := range settings() {
		if !strings.Contains(Usage(), s.name+"=") {
			t.Errorf("Usage() doesn't mention %s", s.name)
		}
	}
}
