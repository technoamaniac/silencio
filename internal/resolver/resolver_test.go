package resolver

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/domains"
)

// startUpstream runs silencio's DNS server as a stand-in upstream, answering example.com with 192.0.2.10 and 2001:db8::10.
func startUpstream(t *testing.T) (addr netip.AddrPort, stop func()) {
	t.Helper()

	return startUpstreamAnswering(t, netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10"))
}

// startUpstreamAnswering is startUpstream answering with ipv4 and ipv6, where an invalid one leaves that family without addresses.
func startUpstreamAnswering(t *testing.T, ipv4, ipv6 netip.Addr) (addr netip.AddrPort, stop func()) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", packetConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	server := dnsserver.New(&dnsserver.Config{
		Domains: domains.NewSet([]string{"example.com"}),
		IPv4:    ipv4,
		IPv6:    ipv6,
		Log:     slog.New(slog.DiscardHandler),
	})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- server.Serve(ctx, []net.PacketConn{packetConn}, listener) }()
	stop = sync.OnceFunc(func() {
		cancel()
		<-served
	})
	t.Cleanup(stop)

	return netip.MustParseAddrPort(packetConn.LocalAddr().String()), stop
}

func TestLookupHost(t *testing.T) {
	server, _ := startUpstream(t)
	unreachable := netip.MustParseAddrPort("127.0.0.1:1")
	r, err := New(&Config{Servers: []netip.AddrPort{unreachable, server}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := r.LookupHost(t.Context(), "API.example.com")
	if err != nil {
		t.Fatal(err)
	}

	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}
	if !slices.Equal(got, want) {
		t.Errorf("LookupHost(API.example.com) = %v, want %v, IPv4 first", got, want)
	}

	if _, err := r.LookupHost(t.Context(), "example.net"); err == nil {
		t.Error("LookupHost(example.net) succeeded, want the refusal as an error")
	}
}

func TestLookupHostCachesForAMinute(t *testing.T) {
	tests := []struct {
		name       string
		ipv4, ipv6 netip.Addr
		wantFound  bool
	}{
		{name: "addresses", ipv4: netip.MustParseAddr("192.0.2.10"), wantFound: true},
		{name: "no such host", wantFound: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, stopServer := startUpstreamAnswering(t, tt.ipv4, tt.ipv6)
			r, err := New(&Config{Servers: []netip.AddrPort{server}})
			if err != nil {
				t.Fatal(err)
			}

			if _, err := r.LookupHost(t.Context(), "example.com"); (err == nil) != tt.wantFound {
				t.Fatalf("LookupHost(example.com) = %v, want found %t", err, tt.wantFound)
			}

			stopServer()
			if _, err := r.LookupHost(t.Context(), "example.com"); (err == nil) != tt.wantFound || !tt.wantFound && !isNotFound(err) {
				t.Errorf("LookupHost within a minute with the server gone = %v, want the cached answer", err)
			}

			r.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
			if _, err := r.LookupHost(t.Context(), "example.com"); err == nil || isNotFound(err) {
				t.Errorf("LookupHost after the cache expired with the server gone = %v, want the server's absence as the error", err)
			}
		})
	}
}

func TestLookupSinkhole(t *testing.T) {
	unspecified4, unspecified6, public6 := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::"), netip.MustParseAddr("2001:db8::10")
	tests := []struct {
		name        string
		ipv4, ipv6  netip.Addr
		stop        bool
		want        []netip.Addr
		wantBlocked bool
	}{
		{name: "public addresses", ipv4: netip.MustParseAddr("192.0.2.10"), ipv6: public6},
		{name: "sinkhole addresses", ipv4: unspecified4, ipv6: unspecified6, want: []netip.Addr{unspecified4, unspecified6}, wantBlocked: true},
		{name: "a sinkhole and a public address", ipv4: unspecified4, ipv6: public6},
		{name: "no such host", wantBlocked: true},
		{name: "upstream not answering", ipv4: unspecified4, stop: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, stop := startUpstreamAnswering(t, tt.ipv4, tt.ipv6)
			r, err := New(&Config{Servers: []netip.AddrPort{server}, NeverDial: NeverDial()})
			if err != nil {
				t.Fatal(err)
			}

			if tt.stop {
				stop()
			}

			got, blocked := r.LookupSinkhole(t.Context(), "example.com")
			if !slices.Equal(got, tt.want) || blocked != tt.wantBlocked {
				t.Errorf("LookupSinkhole(example.com) = %v, %t, want %v, %t", got, blocked, tt.want, tt.wantBlocked)
			}
		})
	}
}

func TestDialContext(t *testing.T) {
	stuck := netip.MustParseAddr("127.0.0.2") // Its connects never finish, as with an address that drops packets.
	local := netip.MustParseAddr("127.0.0.1")
	tests := []struct {
		name      string
		addrs     []netip.Addr
		neverDial string
		wantErr   bool
	}{
		{name: "resolved address", addrs: []netip.Addr{local}},
		{name: "never-dial address refused", addrs: []netip.Addr{local}, neverDial: "127.0.0.0/8", wantErr: true},
		{name: "stuck address raced by the next", addrs: []netip.Addr{stuck, local}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, _ := startUpstream(t)
			cfg := &Config{Servers: []netip.AddrPort{server}}
			if tt.neverDial != "" {
				cfg.NeverDial = []netip.Prefix{netip.MustParsePrefix(tt.neverDial)}
			}

			r, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}

			r.dialer.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
				if strings.HasPrefix(address, stuck.String()+":") {
					<-ctx.Done()

					return ctx.Err()
				}

				return nil
			}

			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}

			defer target.Close()

			r.cache["host.example.com"] = cachedAddrs{addrs: tt.addrs, expires: time.Now().Add(time.Minute)}
			_, port, _ := net.SplitHostPort(target.Addr().String())
			start := time.Now()
			conn, err := r.DialContext(t.Context(), "tcp", net.JoinHostPort("host.example.com", port))
			if err == nil {
				conn.Close()
			}

			if (err != nil) != tt.wantErr || time.Since(start) > dialTimeout/2 {
				t.Errorf("DialContext(%v) = %v after %s, want error %t well within the %s dial timeout", tt.addrs, err, time.Since(start), tt.wantErr, dialTimeout)
			}
		})
	}
}

func TestNeverDial(t *testing.T) {
	set := NeverDial(netip.MustParseAddr("203.0.113.5"), netip.Addr{})
	for addr, want := range map[string]bool{"203.0.113.5": true, "192.168.1.1": true, "127.0.0.1": true, "0.0.0.0": true, "::": true, "224.0.0.251": true, "255.255.255.255": true, "ff02::fb": true, "203.0.113.6": false, "8.8.8.8": false} {
		if got := set.HasAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("NeverDial().HasAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name      string
		ipv4      string
		neverDial string
		stop      bool
		wantLog   string
	}{
		{name: "healthy upstream is silent"},
		{name: "upstream answering with a never-dial address", neverDial: "192.0.2.0/24", wantLog: "silencio's own address"},
		{name: "upstream answering with a sinkhole is silent", ipv4: "0.0.0.0", neverDial: "0.0.0.0/8"},
		{name: "upstream not answering", stop: true, wantLog: "isn't answering"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, stop := startUpstream(t)
			if tt.ipv4 != "" {
				server, stop = startUpstreamAnswering(t, netip.MustParseAddr(tt.ipv4), netip.Addr{})
			}

			cfg := &Config{Servers: []netip.AddrPort{server}}
			if tt.neverDial != "" {
				cfg.NeverDial = []netip.Prefix{netip.MustParsePrefix(tt.neverDial)}
			}

			r, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}

			if tt.stop {
				stop()
			}

			var out strings.Builder
			r.Check(t.Context(), "example.com", slog.New(slog.NewTextHandler(&out, nil)))
			if tt.wantLog == "" && out.Len() > 0 || !strings.Contains(out.String(), tt.wantLog) {
				t.Errorf("Check() logged %q, want %q", out.String(), tt.wantLog)
			}
		})
	}
}
