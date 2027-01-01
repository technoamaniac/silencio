// Package config reads silencio's settings from SILENCIO_* environment variables and an optional .env file, and fills what they leave empty from this host.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/technoamaniac/silencio/internal/iprange"
)

// Config is everything silencio needs to start; each field's tags give its variable, default and usage text.
type Config struct {
	EnvFile               string           `env:"SILENCIO_ENV_FILE" envDefault:".env" usage:"file of KEY=VALUE lines read at startup; the environment wins over it"` // After Load, the file that was read, or empty when there was none.
	DataDir               string           `env:"SILENCIO_DATA" envDefault:"data" usage:"directory for the root CA and learned state"`
	CAName                string           `env:"SILENCIO_CA_NAME" usage:"name shown in the root certificate, to tell several silencios apart, which anyone who downloads the certificate can read; used only when the root is created, at most 48 characters (empty: this host's name)"`
	RulesetDir            string           `env:"SILENCIO_RULESETS" envDefault:"rulesets" usage:"directory of ruleset files (*.txt)"`
	RemoteRulesets        []string         `env:"SILENCIO_REMOTE_RULESETS" usage:"https:// URLs of ruleset files to download and keep up to date, comma-separated; they are loaded after the files in SILENCIO_RULESETS"`
	TrustedRemoteRulesets []string         `env:"SILENCIO_TRUSTED_REMOTE_RULESETS" usage:"https:// URLs of rulesets downloaded like SILENCIO_REMOTE_RULESETS whose rules may also edit response bodies, comma-separated; only list sources you trust to change what sites show"`
	RemoteRefreshInterval time.Duration    `env:"SILENCIO_REMOTE_REFRESH_INTERVAL" envDefault:"24h" usage:"how often remote rulesets are checked for changes, at least 1h"`
	AllowedClients        iprange.Set      `env:"SILENCIO_ALLOWED_CLIENTS" usage:"the only client addresses served, comma-separated IPs or CIDRs (empty: private, link-local and loopback ranges and the /64 of SILENCIO_IPV6); 0.0.0.0/0,::/0 serves everyone"`
	ProxyAddr             string           `env:"SILENCIO_LISTEN_HTTPS" envDefault:":443" usage:"address for intercepted HTTPS"`
	HTTPSProxies          iprange.Set      `env:"SILENCIO_HTTPS_PROXIES" usage:"proxies in front of the HTTPS listener, comma-separated IPs or CIDRs; they must pass TLS through unopened, routed by server name, and start each connection with a PROXY protocol header (version 1 or 2) naming the device"`
	DNSAddr               string           `env:"SILENCIO_LISTEN_DNS" envDefault:":53" usage:"address for DNS (UDP and TCP)"`
	WebAddr               string           `env:"SILENCIO_LISTEN_WEB" envDefault:":8443" usage:"address for the web UI (HTTPS)"`
	WebProxies            iprange.Set      `env:"SILENCIO_WEB_PROXIES" usage:"reverse proxies in front of the web UI, comma-separated IPs or CIDRs, whose X-Forwarded-For is trusted so sign-in limits apply per visitor, not per proxy"`
	WebCert               string           `env:"SILENCIO_WEB_CERT" usage:"certificate file for the web UI (empty: a self-signed one is made in the data directory); needs SILENCIO_WEB_KEY"`
	WebHosts              []string         `env:"SILENCIO_WEB_HOSTS" usage:"the only host names the web UI answers to, comma-separated, for use behind a reverse proxy (empty: IP addresses and localhost); the self-signed certificate covers them"`
	WebKey                string           `env:"SILENCIO_WEB_KEY" usage:"private key file for SILENCIO_WEB_CERT"`
	IPv4                  netip.Addr       `env:"SILENCIO_IPV4" usage:"IPv4 address clients reach silencio at (empty: the address of the default route)"`
	IPv6                  netip.Addr       `env:"SILENCIO_IPV6" usage:"IPv6 address clients reach silencio at (empty: none)"`
	UpstreamDNS           []netip.AddrPort `env:"SILENCIO_UPSTREAM_DNS" usage:"DNS servers for every other lookup and for real addresses, comma-separated IPs with port 53 by default (empty: this host's own, from /etc/resolv.conf)"`
	AdminUsername         string           `env:"SILENCIO_ADMIN_USERNAME" envDefault:"admin" usage:"username the admin signs in with: letters, digits, dots, underscores and hyphens, starting with a letter or digit, up to 64"`
	AdminPasswordHash     string           `env:"SILENCIO_ADMIN_PASSWORD_HASH" usage:"hash of the password for the admin pages (live feed, devices, top hosts), as \"silencio hash-password\" prints it, in single quotes in a .env file; required, silencio will not start without one"`
	DNSRate               int              `env:"SILENCIO_DNS_RATE" envDefault:"200" usage:"DNS queries a second one client may make, with bursts of twice that; over it, queries get no reply (0: no limit)"`
	HTTPSRate             int              `env:"SILENCIO_HTTPS_RATE" envDefault:"100" usage:"new HTTPS connections a second one client may make, with bursts of twice that (0: no limit)"`
	APIRate               int              `env:"SILENCIO_API_RATE" envDefault:"50" usage:"API requests a second one client may make, with bursts of twice that; over it, requests get 429 (0: no limit)"`
	CaptureDir            string           `env:"SILENCIO_CAPTURE_DIR" usage:"directory to save every intercepted response body in, for finding ruleset field numbers; it holds account data, so leave it empty except while debugging"`
	LogLevel              slog.Level       `env:"SILENCIO_LOG_LEVEL" envDefault:"info" usage:"debug, info, warn or error"`
}

// setting is one SILENCIO_* variable, read from a field's tags.
type setting struct {
	field, name, defaultValue, usage string
}

func settings() []setting {
	var all []setting
	for field := range reflect.TypeFor[Config]().Fields() {
		all = append(all, setting{field.Name, field.Tag.Get("env"), field.Tag.Get("envDefault"), field.Tag.Get("usage")})
	}

	return all
}

// Usage describes every setting, for "silencio help".
func Usage() string {
	var b strings.Builder
	b.WriteString("silencio is configured with these variables, set in the environment or in the .env file:\n\n")
	for _, s := range settings() {
		fmt.Fprintf(&b, "  %s=%s\n      %s\n", s.name, s.defaultValue, s.usage)
	}

	return b.String()
}

// Load reads settings from environ, such as os.Environ(), and the .env file it names; unknown SILENCIO_* keys are errors so typos fail loudly.
func Load(environ []string) (*Config, error) {
	values := map[string]string{}
	for _, entry := range environ {
		if key, value, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(key, "SILENCIO_") {
			values[key] = value
		}
	}

	envFile, explicit := values["SILENCIO_ENV_FILE"]
	if !explicit {
		envFile = ".env"
	}

	fileValues, err := readEnvFile(envFile)
	if err != nil && (explicit || !errors.Is(err, fs.ErrNotExist)) {
		return nil, err
	}

	for key, value := range fileValues {
		// Other keys may belong to docker compose or other tools sharing the file.
		if _, set := values[key]; !set && strings.HasPrefix(key, "SILENCIO_") {
			values[key] = value
		}
	}

	byName := map[string]setting{}
	for _, s := range settings() {
		byName[s.name] = s
	}

	for key := range values {
		if _, known := byName[key]; !known {
			return nil, fmt.Errorf("unknown setting %s; run \"silencio help\" for the list", key)
		}
	}

	var cfg Config
	err = env.ParseWithOptions(&cfg, env.Options{Environment: values, FuncMap: map[reflect.Type]env.ParserFunc{
		reflect.TypeFor[[]string]():         func(value string) (any, error) { return splitList(value), nil },
		reflect.TypeFor[[]netip.AddrPort](): func(value string) (any, error) { return parseUpstreams(splitList(value)) },
	}})
	if err != nil {
		var parseErr env.ParseError
		if errors.As(err, &parseErr) {
			for _, s := range byName {
				if s.field == parseErr.Name {
					return nil, fmt.Errorf("%s: %w", s.name, parseErr.Err)
				}
			}
		}

		return nil, err
	}

	cfg.EnvFile = ""
	if fileValues != nil {
		cfg.EnvFile = envFile
	}

	for i, name := range cfg.WebHosts {
		cfg.WebHosts[i] = strings.ToLower(name)
	}

	if cfg.AdminPasswordHash == "" {
		return nil, errors.New(`SILENCIO_ADMIN_PASSWORD_HASH: set one, as "silencio hash-password" prints it, for the admin pages; without one nobody could use them`)
	}

	for name, rate := range map[string]int{"SILENCIO_DNS_RATE": cfg.DNSRate, "SILENCIO_HTTPS_RATE": cfg.HTTPSRate, "SILENCIO_API_RATE": cfg.APIRate} {
		if rate < 0 {
			return nil, fmt.Errorf("%s: use 0 for no limit or a positive number", name)
		}
	}

	if cfg.RemoteRefreshInterval < time.Hour {
		return nil, errors.New("SILENCIO_REMOTE_REFRESH_INTERVAL: use a duration of at least 1h, such as 24h")
	}

	if (cfg.WebCert == "") != (cfg.WebKey == "") {
		return nil, errors.New("SILENCIO_WEB_CERT and SILENCIO_WEB_KEY must be set together")
	}

	if cfg.IPv6.IsValid() && !cfg.IPv6.Is6() {
		return nil, fmt.Errorf("SILENCIO_IPV6 %q: not an IPv6 address", cfg.IPv6)
	}

	if cfg.IPv4.IsValid() && !cfg.IPv4.Is4() {
		return nil, fmt.Errorf("SILENCIO_IPV4 %q: not an IPv4 address", cfg.IPv4)
	}

	return &cfg, nil
}

// splitList splits comma-separated entries, dropping blanks.
func splitList(value string) []string {
	var entries []string
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			entries = append(entries, entry)
		}
	}

	return entries
}

// parseUpstreams reads DNS servers as IPs, with port 53 unless one is given.
func parseUpstreams(servers []string) ([]netip.AddrPort, error) {
	var parsed []netip.AddrPort
	for _, server := range servers {
		if addr, err := netip.ParseAddr(server); err == nil {
			server = netip.AddrPortFrom(addr, 53).String()
		}

		addrPort, err := netip.ParseAddrPort(server)
		if err != nil {
			return nil, fmt.Errorf("%q: use IP addresses, optionally with a port", server)
		}

		parsed = append(parsed, addrPort)
	}

	return parsed, nil
}

// readEnvFile parses KEY=VALUE lines, skipping blanks and # comments and allowing "export " and quoted values, as docker compose's env_file does.
func readEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer f.Close()

	values := map[string]string{}
	scanner := bufio.NewScanner(f)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" {
			return nil, fmt.Errorf("%s:%d: want KEY=VALUE", path, lineNumber)
		}

		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		} else if before, _, found := strings.Cut(value, " #"); found {
			value = strings.TrimSpace(before) // An unquoted value ends at an inline comment, as in docker compose.
		}

		values[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	return values, nil
}
