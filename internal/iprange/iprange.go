// Package iprange holds sets of IP address ranges, such as the clients silencio serves and the addresses it never dials.
package iprange

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// Set is a list of address ranges; it is safe for concurrent use as long as nobody appends to it.
type Set []netip.Prefix

// Local returns the loopback, private, shared (RFC 6598) and link-local ranges of both families.
func Local() Set {
	var set Set
	for _, prefix := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"} {
		set = append(set, netip.MustParsePrefix(prefix))
	}

	return set
}

// Parse reads comma-separated IPs and CIDR ranges, where a bare IP stands for itself alone.
func Parse(value string) (Set, error) {
	var set Set
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}

		prefix, err := netip.ParsePrefix(entry)
		if addr, addrErr := netip.ParseAddr(entry); err != nil && addrErr == nil {
			prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}

		if err != nil {
			return nil, fmt.Errorf("%q: use IP addresses or CIDR ranges", entry)
		}

		set = append(set, prefix.Masked())
	}

	return set, nil
}

// UnmarshalText reads the comma-separated form Parse accepts, so a Set can be a setting.
func (s *Set) UnmarshalText(text []byte) error {
	parsed, err := Parse(string(text))
	if err != nil {
		return err
	}

	*s = parsed

	return nil
}

// HasAddr reports whether addr, with any IPv4-in-IPv6 mapping removed, is in one of the ranges.
func (s Set) HasAddr(addr netip.Addr) bool {
	addr = addr.Unmap()

	return slices.ContainsFunc(s, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}

// ClientAddr returns the address of whoever made req, reading X-Forwarded-For only when the connection comes from a range in s, the trusted proxies.
func (s Set) ClientAddr(req *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(req.RemoteAddr)
	addr, _ := netip.ParseAddr(host)
	addr = addr.Unmap()

	// Walk the chain from the nearest hop; the first address that is not a trusted proxy is the client.
	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.HasAddr(addr); i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}

		addr = hop.Unmap()
	}

	return addr
}
