package apiserver

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/apiserver/config"
)

// listenLocal opens a listener on a free local port that stays open until the test ends.
func listenLocal(t *testing.T) net.Listener {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { l.Close() })

	return l
}

func TestHealth(t *testing.T) {
	https, dns, web := listenLocal(t), listenLocal(t), listenLocal(t)
	closed := listenLocal(t)
	closedAddr := closed.Addr().String()
	closed.Close()

	tests := []struct {
		name    string
		cfg     config.Config
		wantErr string // Empty when Health should succeed.
	}{
		{name: "every listener accepts", cfg: config.Config{ProxyAddr: https.Addr().String(), DNSAddr: dns.Addr().String(), WebAddr: web.Addr().String()}},
		{name: "web listener is down", cfg: config.Config{ProxyAddr: https.Addr().String(), DNSAddr: dns.Addr().String(), WebAddr: closedAddr}, wantErr: "web listener"},
		{name: "every listener is down", cfg: config.Config{ProxyAddr: closedAddr, DNSAddr: closedAddr, WebAddr: closedAddr}, wantErr: "https listener"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			err := Health(ctx, &tt.cfg)
			if (err == nil) != (tt.wantErr == "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Health(%s) = %v, want an error containing %q", tt.name, err, tt.wantErr)
			}
		})
	}
}
