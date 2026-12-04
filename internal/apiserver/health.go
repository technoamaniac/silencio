package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/technoamaniac/silencio/internal/apiserver/config"
)

// Health dials the HTTPS, DNS and web listeners at the addresses in cfg and returns an error naming each that refuses, so a container runtime can tell a running silencio from a stuck one.
func Health(ctx context.Context, cfg *config.Config) error {
	var dialer net.Dialer
	var failed []error
	for _, listener := range []struct{ name, addr string }{{"https", cfg.ProxyAddr}, {"dns", cfg.DNSAddr}, {"web", cfg.WebAddr}} {
		conn, err := dialer.DialContext(ctx, "tcp", listener.addr)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s listener %s: %w", listener.name, listener.addr, err))

			continue
		}

		conn.Close()
	}

	return errors.Join(failed...)
}
