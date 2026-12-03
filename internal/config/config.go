// Package config reads silencio's settings from SILENCIO_* environment variables and an optional .env file.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/iprange"
)

// Config is everything silencio needs to start.
type Config struct {
	EnvFile              string // The .env file that was read, or empty when there was none.
	DataDir              string
	RulesetDir           string
	ProxyAddr            string
	DNSAddr              string
	WebAddr              string
	IPv4                 netip.Addr       // The address DNS answers point to.
	IPv6                 netip.Addr       // Optional; without it, AAAA answers are empty.
	UpstreamDNS          []netip.AddrPort // Where lookups for hosts silencio doesn't intercept go.
	WebHosts             []string
	WebProxies           iprange.Set
	HTTPSProxies         iprange.Set // Proxies in front of the HTTPS listener, which send the PROXY protocol.
	AllowedClients       iprange.Set // The only source addresses DNS, the proxy and the web UI serve.
	WebCert, WebKey      string      // Optional files replacing the web UI's self-signed certificate.
	Subscriptions        []string
	SubscriptionInterval time.Duration
	AdminPassword        string // Empty turns the admin pages off.
	CaptureDir           string // Empty turns response capture off.
	LogLevel             slog.Level
}

// setting is one SILENCIO_* variable, its default and what it's for.
type setting struct {
	name, defaultValue, usage string
}

var settings = []setting{
	{"SILENCIO_ENV_FILE", ".env", "file of KEY=VALUE lines read at startup; the environment wins over it"},
	{"SILENCIO_DATA", "data", "directory for the root CA and learned state"},
	{"SILENCIO_RULESETS", "rulesets", "directory of ruleset files (*.txt)"},
	{"SILENCIO_SUBSCRIPTIONS", "", "https:// URLs of ruleset files to download and keep up to date, comma-separated; they are loaded after the files in SILENCIO_RULESETS"},
	{"SILENCIO_SUBSCRIPTION_INTERVAL", "24h", "how often subscriptions are checked for changes, at least 1h"},
	{"SILENCIO_ALLOWED_CLIENTS", "", "the only client addresses served, comma-separated IPs or CIDRs (empty: private, link-local and loopback ranges and the /64 of SILENCIO_IPV6); 0.0.0.0/0,::/0 serves everyone"},
	{"SILENCIO_LISTEN_HTTPS", ":443", "address for intercepted HTTPS"},
	{"SILENCIO_HTTPS_PROXIES", "", "proxies in front of the HTTPS listener, comma-separated IPs or CIDRs; they must pass TLS through unopened, routed by server name, and start each connection with a PROXY protocol header (version 1 or 2) naming the device"},
	{"SILENCIO_LISTEN_DNS", ":53", "address for DNS (UDP and TCP)"},
	{"SILENCIO_LISTEN_WEB", ":8443", "address for the web UI (HTTPS)"},
	{"SILENCIO_WEB_PROXIES", "", "reverse proxies in front of the web UI, comma-separated IPs or CIDRs, whose X-Forwarded-For is trusted so sign-in limits apply per visitor, not per proxy"},
	{"SILENCIO_WEB_CERT", "", "certificate file for the web UI (empty: a self-signed one is made in the data directory); needs SILENCIO_WEB_KEY"},
	{"SILENCIO_WEB_HOSTS", "", "the only host names the web UI answers to, comma-separated, for use behind a reverse proxy (empty: IP addresses and localhost); the self-signed certificate covers them"},
	{"SILENCIO_WEB_KEY", "", "private key file for SILENCIO_WEB_CERT"},
	{"SILENCIO_IPV4", "", "IPv4 address clients reach silencio at (empty: the address of the default route)"},
	{"SILENCIO_IPV6", "", "IPv6 address clients reach silencio at (empty: none)"},
	{"SILENCIO_UPSTREAM_DNS", "", "DNS servers for every other lookup and for real addresses, comma-separated IPs with port 53 by default (empty: this host's own, from /etc/resolv.conf)"},
	{"SILENCIO_ADMIN_PASSWORD", "", "password for the admin pages (live feed, devices, top hosts); empty turns them off"},
	{"SILENCIO_CAPTURE_DIR", "", "directory to save every intercepted response body in, for finding ruleset field numbers; it holds account data, so leave it empty except while debugging"},
	{"SILENCIO_LOG_LEVEL", "info", "debug, info, warn or error"},
}

// Usage describes every setting, for "silencio help".
func Usage() string {
	var b strings.Builder
	b.WriteString("silencio is configured with these variables, set in the environment or in the .env file:\n\n")
	for _, s := range settings {
		fmt.Fprintf(&b, "  %s=%s\n      %s\n", s.name, s.defaultValue, s.usage)
	}

	return b.String()
}

// Load reads settings from environ, such as os.Environ(), and the .env file it names; unknown SILENCIO_* keys are errors so typos fail loudly.
func Load(environ []string) (Config, error) {
	values := map[string]string{}
	for _, entry := range environ {
		if key, value, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(key, "SILENCIO_") {
			values[key] = value
		}
	}

	var cfg Config
	envFile, explicit := values["SILENCIO_ENV_FILE"]
	if !explicit {
		envFile = ".env"
	}

	fileValues, err := readEnvFile(envFile)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !explicit:
	case err != nil:
		return Config{}, err
	default:
		cfg.EnvFile = envFile
	}

	for key, value := range fileValues {
		// Other keys may belong to docker compose or other tools sharing the file.
		if _, set := values[key]; !set && strings.HasPrefix(key, "SILENCIO_") {
			values[key] = value
		}
	}

	known := map[string]bool{}
	for _, s := range settings {
		known[s.name] = true
		if _, set := values[s.name]; !set {
			values[s.name] = s.defaultValue
		}
	}

	for key := range values {
		if !known[key] {
			return Config{}, fmt.Errorf("unknown setting %s; run \"silencio help\" for the list", key)
		}
	}

	cfg.DataDir = values["SILENCIO_DATA"]
	cfg.RulesetDir = values["SILENCIO_RULESETS"]
	cfg.ProxyAddr = values["SILENCIO_LISTEN_HTTPS"]
	cfg.DNSAddr = values["SILENCIO_LISTEN_DNS"]
	cfg.WebAddr = values["SILENCIO_LISTEN_WEB"]
	for _, name := range strings.Split(values["SILENCIO_WEB_HOSTS"], ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			cfg.WebHosts = append(cfg.WebHosts, name)
		}
	}

	if cfg.WebProxies, err = iprange.Parse(values["SILENCIO_WEB_PROXIES"]); err != nil {
		return Config{}, fmt.Errorf("SILENCIO_WEB_PROXIES %w", err)
	}

	if cfg.HTTPSProxies, err = iprange.Parse(values["SILENCIO_HTTPS_PROXIES"]); err != nil {
		return Config{}, fmt.Errorf("SILENCIO_HTTPS_PROXIES %w", err)
	}

	if cfg.AllowedClients, err = iprange.Parse(values["SILENCIO_ALLOWED_CLIENTS"]); err != nil {
		return Config{}, fmt.Errorf("SILENCIO_ALLOWED_CLIENTS %w", err)
	}

	for _, entry := range strings.Split(values["SILENCIO_SUBSCRIPTIONS"], ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			cfg.Subscriptions = append(cfg.Subscriptions, entry)
		}
	}

	var intervalErr error
	cfg.SubscriptionInterval, intervalErr = time.ParseDuration(values["SILENCIO_SUBSCRIPTION_INTERVAL"])
	if intervalErr != nil || cfg.SubscriptionInterval < time.Hour {
		return Config{}, errors.New("SILENCIO_SUBSCRIPTION_INTERVAL: use a duration of at least 1h, such as 24h")
	}

	cfg.WebCert, cfg.WebKey = values["SILENCIO_WEB_CERT"], values["SILENCIO_WEB_KEY"]
	if (cfg.WebCert == "") != (cfg.WebKey == "") {
		return Config{}, errors.New("SILENCIO_WEB_CERT and SILENCIO_WEB_KEY must be set together")
	}

	cfg.AdminPassword = values["SILENCIO_ADMIN_PASSWORD"]
	cfg.CaptureDir = values["SILENCIO_CAPTURE_DIR"]
	if err := cfg.LogLevel.UnmarshalText([]byte(values["SILENCIO_LOG_LEVEL"])); err != nil {
		return Config{}, fmt.Errorf("SILENCIO_LOG_LEVEL: %w", err)
	}

	upstream := strings.Split(values["SILENCIO_UPSTREAM_DNS"], ",")
	if values["SILENCIO_UPSTREAM_DNS"] == "" {
		upstream, err = readNameservers("/etc/resolv.conf")
		if err != nil {
			return Config{}, fmt.Errorf("finding this host's DNS servers, set SILENCIO_UPSTREAM_DNS: %w", err)
		}
	}

	for _, server := range upstream {
		server = strings.TrimSpace(server)
		if addr, err := netip.ParseAddr(server); err == nil {
			server = netip.AddrPortFrom(addr, 53).String()
		}

		addrPort, err := netip.ParseAddrPort(server)
		if err != nil {
			return Config{}, fmt.Errorf("SILENCIO_UPSTREAM_DNS %q: use IP addresses, optionally with a port", server)
		}

		cfg.UpstreamDNS = append(cfg.UpstreamDNS, addrPort)
	}

	if value := values["SILENCIO_IPV6"]; value != "" {
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is6() {
			return Config{}, fmt.Errorf("SILENCIO_IPV6 %q: not an IPv6 address", value)
		}

		cfg.IPv6 = addr
	}

	if value := values["SILENCIO_IPV4"]; value != "" {
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() {
			return Config{}, fmt.Errorf("SILENCIO_IPV4 %q: not an IPv4 address", value)
		}

		cfg.IPv4 = addr
	} else {
		// Connecting a UDP socket sends nothing but makes the kernel pick the source address of the default route.
		conn, err := net.Dial("udp4", "192.0.2.1:9")
		if err != nil {
			return Config{}, fmt.Errorf("finding this host's IPv4 address, set SILENCIO_IPV4: %w", err)
		}

		cfg.IPv4 = netip.MustParseAddrPort(conn.LocalAddr().String()).Addr()
		conn.Close()
	}

	// Local addresses by default, as dnsmasq's --local-service, so a port opened to the internet by mistake serves no one there.
	if len(cfg.AllowedClients) == 0 {
		cfg.AllowedClients = iprange.Local()
		if cfg.IPv6.IsValid() {
			cfg.AllowedClients = append(cfg.AllowedClients, netip.PrefixFrom(cfg.IPv6, 64).Masked())
		}
	}

	for _, server := range cfg.UpstreamDNS {
		if server.Addr() == cfg.IPv4 || server.Addr() == cfg.IPv6 {
			return Config{}, fmt.Errorf("SILENCIO_UPSTREAM_DNS: %s is silencio itself, which would loop; set it to your network's DNS server", server)
		}
	}

	if len(cfg.UpstreamDNS) == 0 {
		return Config{}, errors.New("this host has no DNS servers in /etc/resolv.conf; set SILENCIO_UPSTREAM_DNS")
	}

	return cfg, nil
}

// readNameservers returns the nameserver addresses in a resolv.conf file.
func readNameservers(path string) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var servers []string
	for line := range strings.Lines(string(content)) {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}

	return servers, nil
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
