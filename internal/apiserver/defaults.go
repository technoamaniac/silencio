package apiserver

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/technoamaniac/silencio/internal/apiserver/config"
	"github.com/technoamaniac/silencio/internal/iprange"
)

// withDefaults fills in what cfg leaves empty from this host: its DNS servers (read from resolvConf), its IPv4 address, its name for the root certificate and the local client ranges; it rejects an upstream that is silencio itself.
func withDefaults(cfg *config.Config, resolvConf string) error {
	if len(cfg.UpstreamDNS) == 0 {
		servers, err := readNameservers(resolvConf)
		if err != nil {
			return fmt.Errorf("finding this host's DNS servers, set SILENCIO_UPSTREAM_DNS: %w", err)
		}

		if len(servers) == 0 {
			return fmt.Errorf("no nameserver in %s, set SILENCIO_UPSTREAM_DNS", resolvConf)
		}

		if cfg.UpstreamDNS, err = config.ParseUpstreams(servers); err != nil {
			return err
		}
	}

	if !cfg.IPv4.IsValid() {
		// Connecting a UDP socket sends nothing but makes the kernel pick the source address of the default route.
		conn, err := net.Dial("udp4", "192.0.2.1:9")
		if err != nil {
			return fmt.Errorf("finding this host's IPv4 address, set SILENCIO_IPV4: %w", err)
		}

		cfg.IPv4 = netip.MustParseAddrPort(conn.LocalAddr().String()).Addr()
		conn.Close()
	}

	if cfg.CAName == "" {
		cfg.CAName, _ = os.Hostname() // A host without a name gets a root without one.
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
			return fmt.Errorf("SILENCIO_UPSTREAM_DNS: %s is silencio itself, which would loop; set it to your network's DNS server", server)
		}
	}

	return nil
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
