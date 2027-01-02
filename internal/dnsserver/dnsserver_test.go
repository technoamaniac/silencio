package dnsserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/rule"
)

// denied is a rule that drops every request to denied.example.com, which silencio intercepts.
var denied = rule.Rule{Ruleset: "Example", Text: "||denied.example.com^"}

// pinned is a rule that redirects lookups of pinned.example.net to an address.
var pinned = rule.Rule{Ruleset: "Example", Text: "||pinned.example.net^$dnsrewrite=192.0.2.20", DNSRewrite: &rule.DNSRewrite{Addr: netip.MustParseAddr("192.0.2.20")}}

// testRules is the Rules of the tests.
var testRules = fakeRules{
	// denied, a host list's entry for ads.example.net, which silencio doesn't intercept, and hosts blocked only for the tests' own device or only for another.
	blocks: map[string]rule.Rule{
		"denied.example.com":  denied,
		"ads.example.net":     {Ruleset: "Hosts", Text: "ads.example.net"},
		"mine.example.net":    {Ruleset: "test", Text: "||mine.example.net^$client=127.0.0.1", Match: rule.Match{Clients: rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("127.0.0.1/32")}}}},
		"theirs.example.net":  {Ruleset: "test", Text: "||theirs.example.net^$client=192.0.2.1", Match: rule.Match{Clients: rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("192.0.2.1/32")}}}},
		"blocked.example.net": {Ruleset: "Hosts", Text: "blocked.example.net"},
	},
	// pinned, a host sent to another name, and hosts silencio intercepts or blocks that are redirected for the tests' own device or for another.
	redirects: map[string][]rule.Rule{
		"pinned.example.net":  {pinned, {Text: "||pinned.example.net^$dnsrewrite=2001:db8::20", DNSRewrite: &rule.DNSRewrite{Addr: netip.MustParseAddr("2001:db8::20")}}},
		"moved.example.net":   {{Text: "||moved.example.net^$dnsrewrite=safe.example.org", DNSRewrite: &rule.DNSRewrite{Name: "safe.example.org"}}},
		"kids.example.com":    {{Text: "||kids.example.com^$dnsrewrite=192.0.2.30,client=127.0.0.1", DNSRewrite: &rule.DNSRewrite{Addr: netip.MustParseAddr("192.0.2.30")}, Match: rule.Match{Clients: rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("127.0.0.1/32")}}}}},
		"theirs.example.com":  {{Text: "||theirs.example.com^$dnsrewrite=192.0.2.30,client=192.0.2.1", DNSRewrite: &rule.DNSRewrite{Addr: netip.MustParseAddr("192.0.2.30")}, Match: rule.Match{Clients: rule.ClientSet{Ranges: iprange.Set{netip.MustParsePrefix("192.0.2.1/32")}}}}},
		"blocked.example.net": {{Text: "||blocked.example.net^$dnsrewrite=192.0.2.30", DNSRewrite: &rule.DNSRewrite{Addr: netip.MustParseAddr("192.0.2.30")}}},
	},
}

// fakeRules is Rules that drops every request to the hosts in blocks and redirects lookups of those in redirects, for the clients each rule applies to.
type fakeRules struct {
	blocks    map[string]rule.Rule
	redirects map[string][]rule.Rule
}

func (f fakeRules) BlocksHost(host string, client netip.Addr) (rule.Rule, bool) {
	r, ok := f.blocks[host]

	return r, ok && r.Match.HasClient(rule.Client{Addr: client})
}

func (f fakeRules) RedirectsHost(host string, client netip.Addr) []rule.Rule {
	var redirecting []rule.Rule
	for _, r := range f.redirects[host] {
		if r.Match.HasClient(rule.Client{Addr: client}) {
			redirecting = append(redirecting, r)
		}
	}

	return redirecting
}

// startServer runs a Server on local UDP and TCP ports and returns their address.
func startServer(t *testing.T, ipv6 netip.Addr, upstream ...netip.AddrPort) string {
	t.Helper()

	return startRecordingServer(t, nil, ipv6, upstream...)
}

// startRecordingServer is startServer that also reports every lookup to recorder.
func startRecordingServer(t *testing.T, recorder Recorder, ipv6 netip.Addr, upstream ...netip.AddrPort) string {
	t.Helper()

	return serveConfig(t, &Config{Upstream: upstream, Recorder: recorder, IPv6: ipv6, Rules: testRules})
}

// listenBoth returns a UDP and a TCP socket on the same free local port; the TCP port may be taken by someone else, so it tries again.
func listenBoth(t testing.TB) (net.PacketConn, net.Listener) {
	t.Helper()

	for range 20 {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		listener, err := net.Listen("tcp", packetConn.LocalAddr().String())
		if err == nil {
			return packetConn, listener
		}

		packetConn.Close()
	}

	t.Fatal("no local port is free for both UDP and TCP")

	return nil, nil
}

// serveConfig starts a server for cfg, answering for example.com and the check host check.example.internal with 192.0.2.10, and returns its address.
func serveConfig(t testing.TB, cfg *Config) string {
	t.Helper()

	packetConn, listener := listenBoth(t)
	cfg.Domains, cfg.CheckHost, cfg.IPv4, cfg.Log = domains.NewSet([]string{"example.com"}), "check.example.internal", netip.MustParseAddr("192.0.2.10"), slog.New(slog.DiscardHandler)
	server := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- server.Serve(ctx, []net.PacketConn{packetConn}, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve returned %v after cancel, want nil", err)
		}
	})

	return packetConn.LocalAddr().String()
}

func TestAnswers(t *testing.T) {
	addr := startServer(t, netip.Addr{})
	tests := []struct {
		name      string
		qname     string
		qtype     uint16
		wantRcode int
		wantIP    string
	}{
		{name: "A for intercepted host", qname: "api.example.com.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "192.0.2.10"},
		{name: "case-insensitive", qname: "API.Example.COM.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "192.0.2.10"},
		{name: "AAAA without IPv6 is empty", qname: "example.com.", qtype: dns.TypeAAAA, wantRcode: dns.RcodeSuccess},
		{name: "HTTPS is empty, defeating ECH", qname: "example.com.", qtype: dns.TypeHTTPS, wantRcode: dns.RcodeSuccess},
		{name: "SVCB is empty", qname: "example.com.", qtype: dns.TypeSVCB, wantRcode: dns.RcodeSuccess},
		{name: "other host refused without upstream", qname: "example.net.", qtype: dns.TypeA, wantRcode: dns.RcodeRefused},
		{name: "A for a host a list blocks, though not intercepted", qname: "ads.example.net.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "0.0.0.0"},
		{name: "A for a host blocked for this device", qname: "mine.example.net.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "0.0.0.0"},
		{name: "host blocked for another device refused without upstream", qname: "theirs.example.net.", qtype: dns.TypeA, wantRcode: dns.RcodeRefused},
		{name: "lookalike refused without upstream", qname: "notexample.com.", qtype: dns.TypeA, wantRcode: dns.RcodeRefused},
		{name: "check host", qname: "check.example.internal.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "192.0.2.10"},
		{name: "check host's subdomain refused without upstream", qname: "sub.check.example.internal.", qtype: dns.TypeA, wantRcode: dns.RcodeRefused},
		{name: "root refused without upstream", qname: ".", qtype: dns.TypeA, wantRcode: dns.RcodeRefused},
	}
	for _, network := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: network}
		for _, tt := range tests {
			t.Run(network+" "+tt.name, func(t *testing.T) {
				reply, _, err := client.ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(tt.qname, tt.qtype), addr)
				if err != nil {
					t.Fatal(err)
				}

				if reply.Rcode != tt.wantRcode {
					t.Errorf("%s %s rcode = %s, want %s", tt.qname, dns.TypeToString[tt.qtype], dns.RcodeToString[reply.Rcode], dns.RcodeToString[tt.wantRcode])
				}

				var gotIP string
				if len(reply.Answer) == 1 {
					gotIP = reply.Answer[0].(*dns.A).A.String()
				}

				if len(reply.Answer) > 1 || gotIP != tt.wantIP {
					t.Errorf("%s %s answer = %v, want %q", tt.qname, dns.TypeToString[tt.qtype], reply.Answer, tt.wantIP)
				}
			})
		}
	}
}

func TestAAAAWithIPv6(t *testing.T) {
	addr := startServer(t, netip.MustParseAddr("2001:db8::10"))
	reply, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion("api.example.com.", dns.TypeAAAA), addr)
	if err != nil {
		t.Fatal(err)
	}

	if len(reply.Answer) != 1 || reply.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::10" {
		t.Errorf("AAAA answer = %v, want 2001:db8::10", reply.Answer)
	}
}

// upstream is a stand-in upstream server and how many queries it has received.
type upstream struct {
	addr    netip.AddrPort
	queries atomic.Int64
	lost    atomic.Int64  // How many of the next queries go unanswered, as if the packets were lost.
	delay   atomic.Int64  // How long each answer takes, in nanoseconds.
	lastID  atomic.Uint32 // The ID of the last query counted.
	forged  atomic.Bool   // Whether answers name another question, as a forged reply that guessed the ID and port may.
	ttl     atomic.Uint32 // The TTL of every answer, 60 if 0.
}

// startUpstream runs an upstream on local UDP and TCP ports that answers every A query with count addresses, each with a TTL of 60 unless told otherwise.
func startUpstream(t testing.TB, count int) *upstream {
	t.Helper()

	packetConn, listener := listenBoth(t)
	u := &upstream{addr: netip.MustParseAddrPort(packetConn.LocalAddr().String())}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		// The loop probe is answered but not counted, so it doesn't disturb what the tests count.
		if query.Question[0].Qtype == dns.TypeHINFO {
			_ = w.WriteMsg(new(dns.Msg).SetRcode(query, dns.RcodeNameError))

			return
		}

		u.queries.Add(1)
		u.lastID.Store(uint32(query.Id))
		if u.lost.Add(-1) >= 0 {
			return
		}

		time.Sleep(time.Duration(u.delay.Load()))

		reply := new(dns.Msg).SetReply(query)
		if u.forged.Load() {
			reply.Question[0].Name = "forged.example.net."
		}

		for i := range count {
			header := dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: cmp.Or(u.ttl.Load(), 60)}
			reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: net.IPv4(192, 0, 2, byte(i+1))})
		}

		_ = w.WriteMsg(reply)
	})
	servers := []*dns.Server{{PacketConn: packetConn, Handler: handler}, {Listener: listener, Handler: handler}}
	for _, server := range servers {
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
	}

	return u
}

func TestForwards(t *testing.T) {
	const dead = math.MaxInt64 // An upstream that loses every query.
	tests := []struct {
		name        string
		network     string
		answers     int     // Addresses each upstream answers with.
		lost        []int64 // One upstream per entry, losing that many queries.
		unreachable bool    // Put a port nobody listens on first.
		forged      bool    // Upstreams answer about another question.
		lookups     int     // Of different names, one after another; defaults to 1.
		wantRcode   int
		wantCount   int
		wantTC      bool
		wantAsked   []int64 // How many queries each upstream received.
	}{
		{name: "udp", network: "udp", answers: 1, lost: []int64{0}, wantCount: 1, wantAsked: []int64{1}},
		{name: "tcp", network: "tcp", answers: 1, lost: []int64{0}, wantCount: 1, wantAsked: []int64{1}},
		{name: "next upstream after a failure", network: "udp", answers: 1, lost: []int64{0}, unreachable: true, wantCount: 1, wantAsked: []int64{1}},
		{name: "silent upstream raced, then skipped", network: "udp", answers: 1, lost: []int64{dead, 0}, lookups: 2, wantCount: 1, wantAsked: []int64{1, 2}},
		{name: "lost packet resent to a single upstream", network: "udp", answers: 1, lost: []int64{1}, wantCount: 1, wantAsked: []int64{2}},
		{name: "large answer truncated over udp", network: "udp", answers: 40, lost: []int64{0}, wantTC: true, wantAsked: []int64{1}},
		{name: "large answer whole over tcp", network: "tcp", answers: 40, lost: []int64{0}, wantCount: 40, wantAsked: []int64{1}},
		{name: "every upstream fails", network: "udp", unreachable: true, wantRcode: dns.RcodeServerFailure},
		{name: "reply about another question refused", network: "udp", answers: 1, lost: []int64{0}, forged: true, wantRcode: dns.RcodeServerFailure, wantAsked: []int64{2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var upstreams []*upstream
			var addrs []netip.AddrPort
			if tt.unreachable {
				addrs = append(addrs, netip.MustParseAddrPort("127.0.0.1:1"))
			}

			for _, lost := range tt.lost {
				u := startUpstream(t, tt.answers)
				u.lost.Store(lost)
				u.forged.Store(tt.forged)
				upstreams = append(upstreams, u)
				addrs = append(addrs, u.addr)
			}

			addr := startServer(t, netip.Addr{}, addrs...)
			client := &dns.Client{Net: tt.network}
			var reply *dns.Msg
			for i := range max(tt.lookups, 1) {
				var err error
				reply, _, err = client.ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(fmt.Sprintf("n%d.example.net.", i), dns.TypeA), addr)
				if err != nil {
					t.Fatal(err)
				}
			}

			if reply.Rcode != tt.wantRcode || reply.Truncated != tt.wantTC || (!tt.wantTC && len(reply.Answer) != tt.wantCount) {
				t.Errorf("last lookup over %s = rcode %s, truncated %t, %d answers, want %s, %t, %d",
					tt.network, dns.RcodeToString[reply.Rcode], reply.Truncated, len(reply.Answer), dns.RcodeToString[tt.wantRcode], tt.wantTC, tt.wantCount)
			}

			var asked []int64
			for _, u := range upstreams {
				asked = append(asked, u.queries.Load())
			}

			if !slices.Equal(asked, tt.wantAsked) {
				t.Errorf("queries received by each upstream = %v, want %v", asked, tt.wantAsked)
			}
		})
	}
}

func TestInterceptedHostsAreNotForwarded(t *testing.T) {
	addr := startServer(t, netip.Addr{}, startUpstream(t, 1).addr)
	reply, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion("api.example.com.", dns.TypeHTTPS), addr)
	if err != nil {
		t.Fatal(err)
	}

	if len(reply.Answer) != 0 {
		t.Errorf("api.example.com HTTPS answer = %v, want empty even with an upstream", reply.Answer)
	}
}

func TestRedirects(t *testing.T) {
	tests := []struct {
		name       string
		network    string // udp when empty.
		qname      string
		qtype      uint16
		upstream   int // Addresses the upstream answers each query with; no upstream when 0.
		wantRcode  int
		wantAnswer []string // Each record as "name ttl class type data".
		wantTC     bool
	}{
		{name: "an address for A", qname: "pinned.example.net.", qtype: dns.TypeA, wantAnswer: []string{"pinned.example.net. 60 IN A 192.0.2.20"}},
		{name: "an address for AAAA", qname: "pinned.example.net.", qtype: dns.TypeAAAA, wantAnswer: []string{"pinned.example.net. 60 IN AAAA 2001:db8::20"}},
		{name: "no records of other types", qname: "pinned.example.net.", qtype: dns.TypeHTTPS},
		{name: "a name, with the upstream's answer for it", qname: "Moved.Example.NET.", qtype: dns.TypeA, upstream: 1, wantAnswer: []string{"Moved.Example.NET. 60 IN CNAME safe.example.org.", "safe.example.org. 60 IN A 192.0.2.1"}},
		{name: "a name, for every type", qname: "moved.example.net.", qtype: dns.TypeHTTPS, upstream: 1, wantAnswer: []string{"moved.example.net. 60 IN CNAME safe.example.org.", "safe.example.org. 60 IN A 192.0.2.1"}},
		{name: "a name without an upstream", qname: "moved.example.net.", qtype: dns.TypeA, wantAnswer: []string{"moved.example.net. 60 IN CNAME safe.example.org."}},
		{name: "a name with a large answer truncated over udp", qname: "moved.example.net.", qtype: dns.TypeA, upstream: 40, wantTC: true},
		{name: "a name with a large answer whole over tcp", network: "tcp", qname: "moved.example.net.", qtype: dns.TypeA, upstream: 2, wantAnswer: []string{"moved.example.net. 60 IN CNAME safe.example.org.", "safe.example.org. 60 IN A 192.0.2.1", "safe.example.org. 60 IN A 192.0.2.2"}},
		{name: "an intercepted host, for the device it names", qname: "kids.example.com.", qtype: dns.TypeA, wantAnswer: []string{"kids.example.com. 60 IN A 192.0.2.30"}},
		{name: "an intercepted host, for another device", qname: "theirs.example.com.", qtype: dns.TypeA, wantAnswer: []string{"theirs.example.com. 60 IN A 192.0.2.10"}},
		{name: "a blocked host", qname: "blocked.example.net.", qtype: dns.TypeA, wantAnswer: []string{"blocked.example.net. 60 IN A 192.0.2.30"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{Rules: testRules}
			if tt.upstream > 0 {
				u := startUpstream(t, tt.upstream)
				u.ttl.Store(3600)
				cfg.Upstream = []netip.AddrPort{u.addr}
			}

			client := &dns.Client{Net: cmp.Or(tt.network, "udp")}
			query := new(dns.Msg).SetQuestion(tt.qname, tt.qtype)
			reply, _, err := client.ExchangeContext(t.Context(), query, serveConfig(t, cfg))
			if err != nil {
				t.Fatal(err)
			}

			// Resolvers drop a reply about another question, so it must be the one asked, not the target's.
			if !slices.Equal(reply.Question, query.Question) {
				t.Errorf("%s %s reply question = %v, want %v", tt.qname, dns.TypeToString[tt.qtype], reply.Question, query.Question)
			}

			var answer []string
			for _, rr := range reply.Answer {
				answer = append(answer, strings.Join(strings.Fields(rr.String()), " "))
			}

			if reply.Rcode != tt.wantRcode || reply.Truncated != tt.wantTC || (!tt.wantTC && !slices.Equal(answer, tt.wantAnswer)) {
				t.Errorf("%s %s = rcode %s, truncated %t, %q, want %s, %t, %q", tt.qname, dns.TypeToString[tt.qtype], dns.RcodeToString[reply.Rcode], reply.Truncated, answer, dns.RcodeToString[tt.wantRcode], tt.wantTC, tt.wantAnswer)
			}
		})
	}
}

type recorded chan activity.Event

func (r recorded) Record(event activity.Event) { r <- event }

func TestLookupsAreRecorded(t *testing.T) {
	events := make(recorded, 5)
	good := startUpstream(t, 1).addr
	addr := startRecordingServer(t, events, netip.Addr{}, good)
	failing := startRecordingServer(t, events, netip.Addr{}, netip.MustParseAddrPort("127.0.0.1:1"))

	for _, q := range []struct{ server, name string }{{addr, "api.example.com."}, {addr, "denied.example.com."}, {addr, "pinned.example.net."}, {addr, "example.net."}, {failing, "example.org."}} {
		if _, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(q.name, dns.TypeA), q.server); err != nil {
			t.Fatal(err)
		}
	}

	// A server records after it replies, so the events may arrive in any order.
	got := map[string]activity.Event{}
	for range 5 {
		event := <-events
		got[event.Host] = event
	}

	for _, want := range []struct {
		host   string
		action activity.Action
		rule   string
	}{{"api.example.com", activity.DNSSteered, ""}, {"denied.example.com", activity.DNSDenied, denied.Text}, {"pinned.example.net", activity.DNSRedirected, pinned.Text}, {"example.net", activity.DNSForwarded, ""}, {"example.org", activity.DNSFailed, ""}} {
		event := got[want.host]
		if event.Host != want.host || event.Action != want.action || event.Rule != want.rule || event.Kind != activity.KindDNS || event.QType != "A" || !event.Client.IP.IsLoopback() {
			t.Errorf("event = %+v, want a %s DNS event for %s from loopback by rule %q", event, want.action, want.host, want.rule)
		}
	}
}

func TestServeAnswersOnEverySocket(t *testing.T) {
	packetConn, listener := listenBoth(t)
	another, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := New(&Config{Domains: domains.NewSet([]string{"example.com"}), IPv4: netip.MustParseAddr("192.0.2.10"), Log: slog.New(slog.DiscardHandler)})
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error)
	go func() { served <- server.Serve(ctx, []net.PacketConn{packetConn, another}, listener) }()
	t.Cleanup(func() {
		cancel()
		<-served
	})

	for _, conn := range []net.PacketConn{packetConn, another} {
		client := &dns.Client{Timeout: time.Second}
		if reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), conn.LocalAddr().String()); err != nil || len(reply.Answer) != 1 {
			t.Errorf("query to %s = %v, %v, want an answer", conn.LocalAddr(), reply, err)
		}
	}
}

func TestClientsOutsideTheAllowedRangesGetNoAnswer(t *testing.T) {
	addr := serveConfig(t, &Config{AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	for _, network := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: network, Timeout: 200 * time.Millisecond}
		if reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr); err == nil {
			t.Errorf("%s query from 127.0.0.1 with only 10.0.0.0/8 allowed = %v, want no answer", network, reply)
		}
	}
}

func TestLookup(t *testing.T) {
	unreachable := netip.MustParseAddrPort("127.0.0.1:1")
	tests := []struct {
		name          string
		cachedAge     time.Duration // How old the cached answer is; zero for none.
		upstreamDown  bool
		wantRcode     int
		wantTTL       uint32
		wantQueries   int64 // Asked of the upstream, by both lookups and any refresh.
		wantRefreshed bool  // Whether the cache holds a new answer afterwards.
	}{
		{name: "asks upstream once, then answers from the cache", wantTTL: 60, wantQueries: 1},
		{name: "refreshes in the background near expiry", cachedAge: 55 * time.Second, wantTTL: 5, wantQueries: 1, wantRefreshed: true},
		{name: "asks upstream again after expiry", cachedAge: 61 * time.Second, wantTTL: 60, wantQueries: 1},
		{name: "expired answer when no upstream answers", cachedAge: 61 * time.Second, upstreamDown: true, wantTTL: staleTTL},
		{name: "failure with nothing cached", upstreamDown: true, wantRcode: dns.RcodeServerFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := startUpstream(t, 1)
			server := New(&Config{Upstream: []netip.AddrPort{up.addr}, Log: slog.New(slog.DiscardHandler)})
			server.newID = func() uint16 { return 0x0bad }
			if tt.upstreamDown {
				server.cfg.Upstream = []netip.AddrPort{unreachable}
			}

			query := new(dns.Msg).SetQuestion("example.net.", dns.TypeA)
			query.Id = 0x4242
			if tt.cachedAge > 0 {
				server.cache.put(query, upstreamReply(dns.RcodeSuccess, aRecord(60)), time.Now().Add(-tt.cachedAge))
			}

			got := unpack(t, server.lookup(t.Context(), query, false))
			server.lookup(t.Context(), query, false)
			server.refreshes.Wait()

			var ttl uint32
			if len(got.Answer) > 0 {
				ttl = got.Answer[0].Header().Ttl
			}

			if got.Rcode != tt.wantRcode || ttl != tt.wantTTL || up.queries.Load() != tt.wantQueries {
				t.Errorf("lookup = rcode %s, TTL %d, %d upstream queries, want %s, %d, %d",
					dns.RcodeToString[got.Rcode], ttl, up.queries.Load(), dns.RcodeToString[tt.wantRcode], tt.wantTTL, tt.wantQueries)
			}

			// The upstream sees silencio's own ID, so a client that picks one learns nothing a forged reply needs; the client gets its own back.
			if got.Id != query.Id || tt.wantQueries > 0 && up.lastID.Load() != 0x0bad {
				t.Errorf("ids = %#x to the client and %#x upstream, want the client's %#x and silencio's 0xbad", got.Id, up.lastID.Load(), query.Id)
			}

			if cached, _, _ := server.cache.get(query, time.Now()); tt.wantRefreshed && unpack(t, cached).Answer[0].Header().Ttl != 60 {
				t.Errorf("cached TTL after refresh = %s, want 60", unpack(t, cached).Answer[0])
			}
		})
	}
}

func TestLookupsOfTheSameNameAskUpstreamOnce(t *testing.T) {
	up := startUpstream(t, 1)
	up.delay.Store(int64(100 * time.Millisecond))
	server := New(&Config{Upstream: []netip.AddrPort{up.addr}, Log: slog.New(slog.DiscardHandler)})

	queries, replies := make([]*dns.Msg, 20), make([][]byte, 20)
	var asking sync.WaitGroup
	for i := range queries {
		// Each client writes the name in its own case and uses its own id, as DNS 0x20 and every stub resolver do.
		queries[i] = new(dns.Msg).SetQuestion([]string{"example.net.", "EXAMPLE.net."}[i%2], dns.TypeA)
		queries[i].Id = uint16(i + 1)
		asking.Go(func() { replies[i] = server.lookup(t.Context(), queries[i], false) })
	}

	asking.Wait()

	for i, query := range queries {
		got := unpack(t, replies[i])
		if got.Id != query.Id || got.Question[0].Name != query.Question[0].Name || len(got.Answer) != 1 {
			t.Errorf("reply = id %d, question %s, %d answers, want the query's id %d and question %s, 1 answer", got.Id, got.Question[0].Name, len(got.Answer), query.Id, query.Question[0].Name)
		}
	}

	if n := up.queries.Load(); n != 1 {
		t.Errorf("upstream asked %d times by %d clients asking at once, want 1", n, len(queries))
	}
}

// blocks is a Resolver whose upstream blocks the hosts it holds, answering them with their addresses, and that records every host it is asked about.
type blocks struct {
	hosts map[string][]netip.Addr
	asked chan string
}

func (b blocks) LookupSinkhole(_ context.Context, host string) ([]netip.Addr, bool) {
	b.asked <- host
	addrs, ok := b.hosts[host]

	return addrs, ok
}

func TestSteer(t *testing.T) {
	resolver := blocks{
		hosts: map[string][]netip.Addr{
			"ads.example.com":  {netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::")},
			"gone.example.com": nil,
		},
		asked: make(chan string, 1),
	}
	addr := serveConfig(t, &Config{Resolver: resolver, Rules: testRules})
	tests := []struct {
		name      string
		qname     string
		qtype     uint16
		wantAsked string
		wantRcode int
		wantIP    string
	}{
		{name: "HTTPS is empty without a lookup", qname: "www.example.com.", qtype: dns.TypeHTTPS, wantRcode: dns.RcodeSuccess},
		{name: "silencio's address once the real one is known", qname: "API.example.com.", qtype: dns.TypeA, wantAsked: "api.example.com", wantRcode: dns.RcodeSuccess, wantIP: "192.0.2.10"},
		{name: "the upstream's sinkhole", qname: "ads.example.com.", qtype: dns.TypeA, wantAsked: "ads.example.com", wantRcode: dns.RcodeSuccess, wantIP: "0.0.0.0"},
		{name: "the upstream's sinkhole of the asked family", qname: "ads.example.com.", qtype: dns.TypeAAAA, wantAsked: "ads.example.com", wantRcode: dns.RcodeSuccess, wantIP: "::"},
		{name: "the upstream's no such name", qname: "gone.example.com.", qtype: dns.TypeA, wantAsked: "gone.example.com", wantRcode: dns.RcodeNameError},
		{name: "no address for a host a rule blocks, without a lookup", qname: "denied.example.com.", qtype: dns.TypeA, wantRcode: dns.RcodeSuccess, wantIP: "0.0.0.0"},
		{name: "no address of the asked family", qname: "denied.example.com.", qtype: dns.TypeAAAA, wantRcode: dns.RcodeSuccess, wantIP: "::"},
		{name: "HTTPS is empty for a host a rule blocks", qname: "denied.example.com.", qtype: dns.TypeHTTPS, wantRcode: dns.RcodeSuccess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(tt.qname, tt.qtype), addr)
			if err != nil {
				t.Fatal(err)
			}

			var asked string
			select {
			case asked = <-resolver.asked:
			default:
			}

			var gotIP string
			for _, rr := range reply.Answer {
				switch rr := rr.(type) {
				case *dns.A:
					gotIP += rr.A.String()
				case *dns.AAAA:
					gotIP += rr.AAAA.String()
				}
			}

			if asked != tt.wantAsked || reply.Rcode != tt.wantRcode || gotIP != tt.wantIP {
				t.Errorf("%s %s = %s %q after looking up %q, want %s %q after looking up %q", tt.qname, dns.TypeToString[tt.qtype],
					dns.RcodeToString[reply.Rcode], gotIP, asked, dns.RcodeToString[tt.wantRcode], tt.wantIP, tt.wantAsked)
			}
		})
	}
}

// bypasses is a Bypasser that is bypassed for everyone or for no one.
type bypasses bool

func (s bypasses) IsBypassed(netip.Addr) bool { return bool(s) }

func TestBypassedClientsGetTheRealAnswer(t *testing.T) {
	u := startUpstream(t, 1)
	u.ttl.Store(3600)
	tests := []struct {
		name       string
		bypassed   bypasses
		qname      string
		wantIP     string
		wantTTL    uint32
		wantAction activity.Action
	}{
		{"an intercepted host, for a minute at most", true, "api.example.com.", "192.0.2.1", answerTTL, activity.DNSBypassed},
		{"a host a rule blocks", true, "denied.example.com.", "192.0.2.1", answerTTL, activity.DNSBypassed},
		{"a host a list blocks", true, "ads.example.net.", "192.0.2.1", answerTTL, activity.DNSBypassed},
		{"a host a rule redirects", true, "pinned.example.net.", "192.0.2.1", answerTTL, activity.DNSBypassed},
		{"the check host, still silencio's", true, "check.example.internal.", "192.0.2.10", answerTTL, activity.DNSSteered},
		{"any other host, for as long as the upstream says", true, "example.net.", "192.0.2.1", 3600, activity.DNSForwarded},
		{"an intercepted host, when not bypassed", false, "api.example.com.", "192.0.2.10", answerTTL, activity.DNSSteered},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events := make(recorded, 1)
			addr := serveConfig(t, &Config{Upstream: []netip.AddrPort{u.addr}, Recorder: events, Rules: testRules, Bypasser: tt.bypassed})
			reply, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(tt.qname, dns.TypeA), addr)
			if err != nil {
				t.Fatal(err)
			}

			if len(reply.Answer) != 1 || reply.Answer[0].(*dns.A).A.String() != tt.wantIP || reply.Answer[0].Header().Ttl != tt.wantTTL {
				t.Errorf("%s A = %v, want %s for %ds", tt.qname, reply.Answer, tt.wantIP, tt.wantTTL)
			}

			if event := <-events; event.Action != tt.wantAction {
				t.Errorf("%s recorded as %q, want %q", tt.qname, event.Action, tt.wantAction)
			}
		})
	}
}

func TestClientsOverTheirLimitGetNoAnswer(t *testing.T) {
	addr := serveConfig(t, &Config{Limiter: limiter.New(&limiter.Config{Rate: 0.001, Burst: 2})}) // Two queries in a burst.
	client := &dns.Client{Timeout: 200 * time.Millisecond}
	for i := range 2 {
		if _, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr); err != nil {
			t.Fatalf("query %d within the limit: %v", i+1, err)
		}
	}

	if reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr); err == nil {
		t.Errorf("third query within a moment = %v, want no answer", reply)
	}
}

func TestTCPConnectionsPastTheMostHeldAreClosed(t *testing.T) {
	caps := map[string]func(*Config){
		"in all":          func(cfg *Config) { cfg.maxTCPConns = 1 },
		"from one client": func(cfg *Config) { cfg.maxClientTCPConns = 1 },
	}
	for name, configure := range caps {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{}
			configure(cfg)
			addr := serveConfig(t, cfg)
			held, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}

			defer held.Close()

			client := &dns.Client{Net: "tcp", Timeout: time.Second}
			if reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr); err == nil {
				t.Fatalf("query on a second connection while one is held = %v, want the connection closed", reply)
			}

			// The server sees the held connection close a moment after the client does.
			held.Close()
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if _, _, err := client.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), addr); err == nil {
					break
				}

				if time.Now().After(deadline) {
					t.Fatal("queries over TCP kept failing after the held connection closed, want its place freed")
				}
			}
		})
	}
}

func TestServeStopsWhenTheUpstreamLoopsBack(t *testing.T) {
	packetConn, listener := listenBoth(t)
	silencio := packetConn.LocalAddr().String()

	// The upstream forwards every query to silencio, as a router whose DNS server is set to silencio would.
	upstreamConn, upstreamListener := listenBoth(t)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(query, silencio)
		if err != nil {
			reply = new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
		}

		_ = w.WriteMsg(reply)
	})
	for _, server := range []*dns.Server{{PacketConn: upstreamConn, Handler: handler}, {Listener: upstreamListener, Handler: handler}} {
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
	}

	server := New(&Config{
		Domains:  domains.NewSet([]string{"example.com"}),
		IPv4:     netip.MustParseAddr("192.0.2.10"),
		Upstream: []netip.AddrPort{netip.MustParseAddrPort(upstreamConn.LocalAddr().String())},
		Log:      slog.New(slog.DiscardHandler),
	})
	served := make(chan error, 1)
	go func() { served <- server.Serve(t.Context(), []net.PacketConn{packetConn}, listener) }()

	select {
	case err := <-served:
		if !errors.Is(err, ErrLoop) {
			t.Errorf("Serve with an upstream that forwards to silencio = %v, want ErrLoop", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve with an upstream that forwards to silencio kept running, want ErrLoop")
	}
}
