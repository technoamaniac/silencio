package resolver

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/dnsserver"
	"github.com/technoamaniac/silencio/internal/domains"
)

// startUpstream runs silencio's DNS server as a stand-in upstream, answering example.com with 192.0.2.10 and 2001:db8::10.
func startUpstream(t *testing.T) (addr netip.AddrPort, stop func()) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", packetConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	server := dnsserver.New(dnsserver.Config{
		Domains: domains.NewSet([]string{"example.com"}),
		IPv4:    netip.MustParseAddr("192.0.2.10"),
		IPv6:    netip.MustParseAddr("2001:db8::10"),
		Log:     slog.New(slog.DiscardHandler),
	})
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- server.Serve(ctx, packetConn, listener) }()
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
	r, err := New(Config{Servers: []netip.AddrPort{unreachable, server}})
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
	server, stopServer := startUpstream(t)
	r, err := New(Config{Servers: []netip.AddrPort{server}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.LookupHost(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}

	stopServer()
	if _, err := r.LookupHost(t.Context(), "example.com"); err != nil {
		t.Errorf("LookupHost within a minute with the server gone = %v, want the cached answer", err)
	}

	r.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := r.LookupHost(t.Context(), "example.com"); err == nil {
		t.Error("LookupHost after the cache expired with the server gone succeeded, want an error")
	}
}

func TestDialContextUsesResolvedAddress(t *testing.T) {
	server, _ := startUpstream(t)
	r, err := New(Config{Servers: []netip.AddrPort{server}})
	if err != nil {
		t.Fatal(err)
	}

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer target.Close()

	r.cache["local.example.com"] = cachedAddrs{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, expires: time.Now().Add(time.Minute)}
	_, port, _ := net.SplitHostPort(target.Addr().String())
	conn, err := r.DialContext(t.Context(), "tcp", net.JoinHostPort("local.example.com", port))
	if err != nil {
		t.Fatal(err)
	}

	conn.Close()
}

func TestDialContextRefusesNeverDialAddresses(t *testing.T) {
	server, _ := startUpstream(t)
	r, err := New(Config{Servers: []netip.AddrPort{server}, NeverDial: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer target.Close()

	r.cache["looped.example.com"] = cachedAddrs{addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, expires: time.Now().Add(time.Minute)}
	_, port, _ := net.SplitHostPort(target.Addr().String())
	if conn, err := r.DialContext(t.Context(), "tcp", net.JoinHostPort("looped.example.com", port)); err == nil {
		conn.Close()
		t.Error("DialContext connected to a never-dial address, want an error")
	}
}
