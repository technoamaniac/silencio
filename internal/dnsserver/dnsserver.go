// Package dnsserver answers DNS for hosts a rule redirects with the name or address it gives, for hosts a rule blocks outright with 0.0.0.0 and ::, for intercepted hosts with silencio's own address or the upstream's answer when the upstream blocks them, and forwards the rest upstream, caching the answers, as it does every query from a device bypassing silencio.
package dnsserver

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/rule"
)

const (
	// answerTTL is short so that clients notice soon when silencio stops intercepting a host.
	answerTTL      = 60
	forwardTimeout = 2 * time.Second
	// hedgeDelay is how long an upstream has to answer before the next is asked too, as RFC 8305 waits before racing another address.
	hedgeDelay = 250 * time.Millisecond
)

// ErrLoop is what Serve returns when its probe comes back from upstream, so the upstream forwards to silencio and every forwarded query would circle until it timed out.
var ErrLoop = errors.New("the upstream DNS sends queries back to silencio: set SILENCIO_UPSTREAM_DNS to a server that doesn't forward to silencio")

// errOtherQuestion marks an upstream reply that isn't about the question asked, which a forged one can be.
var errOtherQuestion = errors.New("reply is for another question")

// Domains reports whether silencio intercepts a host.
type Domains interface {
	IsIntercepted(host string) bool
}

// Rules finds the rule that drops every request to a host from a client, a host list's entry included, and the rules that redirect its lookups.
type Rules interface {
	BlocksHost(host string, client netip.Addr) (rule.Rule, bool)
	RedirectsHost(host string, client netip.Addr) []rule.Rule
}

// Recorder is told about every lookup; it must not block.
type Recorder interface {
	Record(activity.Event)
}

// Limiter says whether a client may make another request now.
type Limiter interface {
	Allow(client netip.Addr) bool
}

// Resolver finds the real addresses of intercepted hosts and caches them for the proxy, reporting the hosts the upstream blocks with the addresses it gave.
type Resolver interface {
	LookupSinkhole(ctx context.Context, host string) ([]netip.Addr, bool)
}

// Bypasser says whether the admin has a client bypass silencio.
type Bypasser interface {
	IsBypassed(client netip.Addr) bool
}

// Config holds the addresses silencio answers with, where IPv6 may be invalid to leave AAAA answers empty, and the servers other queries go to, where none means refusing them; Recorder may be nil.
type Config struct {
	Domains        Domains
	CheckHost      string // A name answered like an intercepted host though no ruleset names it, so the setup page can tell whether a device uses silencio.
	Rules          Rules  // When set, a host its rules redirect gets their answer, and one they block outright 0.0.0.0 and ::, so devices never connect.
	IPv4           netip.Addr
	IPv6           netip.Addr
	Upstream       []netip.AddrPort
	Recorder       Recorder
	Resolver       Resolver    // When set, asked for an intercepted host's real addresses before answering, so a host the upstream blocks gets the upstream's answer and the proxy finds the rest cached.
	AllowedClients iprange.Set // The only source addresses answered; empty answers everyone.
	Limiter        Limiter     // When set, a client over its limit gets no reply.
	Bypasser       Bypasser    // When set, a client bypassing silencio gets blocked and intercepted hosts looked up as any other.
	Log            *slog.Logger

	maxTCPConns       int // Tests lower these from limits.DNSConnections and limits.DNSConnectionsPerClient.
	maxClientTCPConns int
}

// Server is the DNS server devices are pointed at; it is safe for concurrent use.
type Server struct {
	cfg       *Config
	cache     *cache
	flights   flights        // Questions being asked of the upstreams.
	refreshes sync.WaitGroup // Background refreshes, waited for when Serve returns.
	preferred atomic.Int64   // The upstream that answered last, in cfg.Upstream, which is asked first.
	probe     string         // A random name only silencio asks for, so seeing it asked of silencio means a loop.
	looped    chan struct{}  // Closed when the probe comes back.
	loopOnce  sync.Once
	newID     func() uint16 // The ID of each query sent upstream, random, so a client can't know what a forged reply needs (RFC 5452).
	tcpConns  *limiter.Conns[struct{}]
}

// New returns a Server for cfg.
func New(cfg *Config) *Server {
	probe := strings.ToLower(rand.Text() + "." + rand.Text() + ".")

	tcpConns := limiter.NewConns[struct{}](cmp.Or(cfg.maxTCPConns, limits.DNSConnections), cmp.Or(cfg.maxClientTCPConns, limits.DNSConnectionsPerClient), nil)

	return &Server{cfg: cfg, cache: newCache(), probe: probe, looped: make(chan struct{}), newID: dns.Id, tcpConns: tcpConns}
}

// Serve answers queries on packetConns (UDP sockets, which may share a port) and listener (TCP) until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, packetConns []net.PacketConn, listener net.Listener) error {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) { s.answer(ctx, w, query) })
	capped := &tcpListener{Listener: listener, conns: s.tcpConns, allowed: s.cfg.AllowedClients, log: s.cfg.Log}
	servers := []*dns.Server{{Listener: capped, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}}
	for _, packetConn := range packetConns {
		servers = append(servers, &dns.Server{PacketConn: packetConn, Handler: handler})
	}

	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() { errs <- server.ActivateAndServe() }()
	}

	s.refreshes.Go(func() { s.sendProbe(ctx) })

	var err error
	stopped := 0
	select {
	case <-ctx.Done():
	case err = <-errs:
		stopped++
	case <-s.looped:
		err = ErrLoop
	}

	// Closing the sockets stops every server, even one that hasn't finished starting.
	for _, packetConn := range packetConns {
		packetConn.Close()
	}

	listener.Close()
	for ; stopped < len(servers); stopped++ {
		<-errs
	}

	s.refreshes.Wait()

	if ctx.Err() != nil {
		return nil
	}

	return err
}

// answer replies with a rule's answer for hosts it redirects, with no address for hosts a rule blocks outright, with silencio's for intercepted hosts, and with no records for their HTTPS and SVCB, so clients can't switch to ECH, and forwards everything else.
func (s *Server) answer(ctx context.Context, w dns.ResponseWriter, query *dns.Msg) {
	// Others get no reply at all, as dnsmasq's --local-service, so silencio can't be used to amplify floods of spoofed queries.
	client, _ := netip.ParseAddrPort(w.RemoteAddr().String())
	if len(s.cfg.AllowedClients) > 0 && !s.cfg.AllowedClients.HasAddr(client.Addr()) {
		return
	}

	// The probe asked of silencio has come back through the upstream; it gets no reply, which ends the circle.
	if len(query.Question) == 1 && strings.EqualFold(query.Question[0].Name, s.probe) {
		s.loopOnce.Do(func() { close(s.looped) })

		return
	}

	// A client over its limit is dropped without a reply, as BIND's response rate limiting does, so a flood costs silencio no more than it must.
	if s.cfg.Limiter != nil && !s.cfg.Limiter.Allow(client.Addr()) {
		s.cfg.Log.Debug("dropping a query over the limit", "client", client.Addr())

		return
	}

	if len(query.Question) != 1 {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(query, dns.RcodeFormatError))

		return
	}

	start := time.Now()
	question := query.Question[0]
	name := strings.TrimSuffix(strings.ToLower(question.Name), ".")
	redirecting := s.redirects(question, name, client.Addr())
	denying, denied := s.blocks(question, name, client.Addr())
	intercepted := question.Qclass == dns.ClassINET && s.isIntercepted(name)
	// The check host is answered whatever the bypass, so the setup page can still test the device.
	bypassed := (len(redirecting) > 0 || denied || intercepted) && name != s.cfg.CheckHost && s.cfg.Bypasser != nil && s.cfg.Bypasser.IsBypassed(client.Addr())
	_, overTCP := w.RemoteAddr().(*net.TCPAddr)
	action := activity.DNSForwarded
	var wire []byte
	switch {
	// A redirect beats a block, so a rule can send a site that a host list blocks to another address.
	case len(redirecting) > 0 && !bypassed:
		s.cfg.Log.InfoContext(ctx, "lookup redirected", "name", name, "ruleset", redirecting[0].Ruleset, "rule", redirecting[0].Text)
		action, wire = activity.DNSRedirected, s.redirect(ctx, query, redirecting, overTCP)

	case denied && !bypassed:
		s.cfg.Log.InfoContext(ctx, "lookup denied", "name", name, "ruleset", denying.Ruleset, "rule", denying.Text)
		action, wire = activity.DNSDenied, pack(withAddress(new(dns.Msg).SetReply(query), netip.IPv4Unspecified(), netip.IPv6Unspecified()))

	case intercepted && !bypassed:
		action, wire = s.answerIntercepted(ctx, query, name)

	case len(s.cfg.Upstream) == 0:
		wire = pack(new(dns.Msg).SetRcode(query, dns.RcodeRefused))

	default:
		wire = s.lookup(ctx, query, overTCP)
		// A bypassing device gets the real answer, but only for as long as silencio's own, so it comes back to silencio soon after the bypass ends.
		if bypassed {
			action, wire = activity.DNSBypassed, capTTL(wire, answerTTL)
		}
	}

	// A UDP client gets a truncated answer and retries over TCP itself, as CoreDNS's forward plugin does.
	if !overTCP {
		size := dns.MinMsgSize
		if opt := query.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}

		wire = truncate(wire, size)
	}

	if _, err := w.Write(wire); err != nil && !errors.Is(err, net.ErrClosed) {
		s.cfg.Log.Debug("could not write dns reply", "name", name, "err", err)
	}

	if s.cfg.Recorder == nil {
		return
	}

	if rcode := rcodeOf(wire); rcode == dns.RcodeServerFailure || rcode == dns.RcodeRefused {
		action = activity.DNSFailed
	}

	event := activity.Event{Time: start, Kind: activity.KindDNS, Host: name, Action: action, QType: dns.TypeToString[question.Qtype], DurationMs: time.Since(start).Milliseconds()}
	if client.IsValid() {
		event.Client.IP = client.Addr()
	}

	switch action {
	case activity.DNSRedirected:
		event.Rule, event.Ruleset = redirecting[0].Text, redirecting[0].Ruleset
	case activity.DNSDenied:
		event.Rule, event.Ruleset = denying.Text, denying.Ruleset
	}

	s.cfg.Recorder.Record(event)
}

// isIntercepted reports whether silencio answers for name with its own address.
func (s *Server) isIntercepted(name string) bool {
	return (s.cfg.CheckHost != "" && name == s.cfg.CheckHost) || s.cfg.Domains.IsIntercepted(name)
}

// redirects returns the rules that redirect lookups of name from client, if question is about the internet.
func (s *Server) redirects(question dns.Question, name string, client netip.Addr) []rule.Rule {
	if s.cfg.Rules == nil || question.Qclass != dns.ClassINET {
		return nil
	}

	return s.cfg.Rules.RedirectsHost(name, client)
}

// blocks returns the rule that blocks name outright for client, if one does and question is about the internet.
func (s *Server) blocks(question dns.Question, name string, client netip.Addr) (rule.Rule, bool) {
	if s.cfg.Rules == nil || question.Qclass != dns.ClassINET {
		return rule.Rule{}, false
	}

	return s.cfg.Rules.BlocksHost(name, client)
}

// redirect answers query as rules say, from Rules.RedirectsHost: with a CNAME to the first's name followed by the upstream's records of that name, or with their addresses of the question's family.
func (s *Server) redirect(ctx context.Context, query *dns.Msg, rules []rule.Rule, overTCP bool) []byte {
	reply := new(dns.Msg).SetReply(query)
	target := rules[0].DNSRewrite.Name
	if target == "" {
		addrs := make([]netip.Addr, len(rules))
		for i, r := range rules {
			addrs[i] = r.DNSRewrite.Addr
		}

		reply.Authoritative = true

		return pack(withAddresses(reply, addrs...))
	}

	// The target is asked of the upstream, never answered by silencio's own rules, so a redirect is one hop and never a loop.
	if len(s.cfg.Upstream) > 0 {
		asked := query.Copy()
		asked.Question[0].Name = dns.Fqdn(target)
		reply = new(dns.Msg)
		if reply.Unpack(s.lookup(ctx, asked, overTCP)) != nil {
			return pack(new(dns.Msg).SetRcode(query, dns.RcodeServerFailure))
		}

		reply.Question = query.Question
	}

	question := query.Question[0]
	cname := &dns.CNAME{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: answerTTL}, Target: dns.Fqdn(target)}
	reply.Answer = append([]dns.RR{cname}, reply.Answer...)
	shortenTTLs(reply, answerTTL)
	reply.Compress = true

	return pack(reply)
}

// answerIntercepted answers a lookup of name, an intercepted host, and says what it did.
func (s *Server) answerIntercepted(ctx context.Context, query *dns.Msg, name string) (activity.Action, []byte) {
	reply, steered := s.steer(ctx, query, name)
	if !steered {
		return activity.DNSForwarded, pack(reply)
	}

	return activity.DNSSteered, pack(reply)
}

// steer returns silencio's own address for name, an intercepted host, once its real one is known, or the upstream's answer and false when the upstream blocks it, as a forwarding resolver would.
func (s *Server) steer(ctx context.Context, query *dns.Msg, name string) (*dns.Msg, bool) {
	question := query.Question[0]
	reply := new(dns.Msg).SetReply(query)
	// The client connects next, so finding the real server now also takes that lookup off the first request's path.
	if s.cfg.Resolver != nil && (question.Qtype == dns.TypeA || question.Qtype == dns.TypeAAAA) {
		lookupCtx, cancel := context.WithTimeout(ctx, forwardTimeout)
		blocked, isBlocked := s.cfg.Resolver.LookupSinkhole(lookupCtx, name)
		cancel()

		if isBlocked {
			return passBlock(reply, blocked), false
		}
	}

	return withAddress(reply, s.cfg.IPv4, s.cfg.IPv6), true
}

// sendProbe asks every upstream for the probe name, as CoreDNS's loop plugin does, so an upstream that forwards to silencio sends it back to answer.
func (s *Server) sendProbe(ctx context.Context) {
	client := &dns.Client{Net: "udp", Timeout: forwardTimeout}
	probe := new(dns.Msg).SetQuestion(s.probe, dns.TypeHINFO)
	for _, upstream := range s.cfg.Upstream {
		_, _, _ = client.ExchangeContext(ctx, probe, upstream.String())
	}
}

// lookup answers query in wire format from the cache, refreshing answers about to expire in the background, and otherwise asks upstream, falling back to an expired answer when no upstream answers (RFC 8767).
func (s *Server) lookup(ctx context.Context, query *dns.Msg, overTCP bool) []byte {
	cached, fresh, refresh := s.cache.get(query, time.Now())
	if refresh {
		query := query.Copy()
		s.refreshes.Go(func() { s.ask(ctx, query, overTCP) })
	}

	if fresh {
		return cached
	}

	got := s.ask(ctx, query, overTCP)
	if got.err == nil {
		// A reply that is cached is answered as a cached one is, so every answer is made the same way.
		if got.entry != nil {
			if wire := got.entry.replyTo(query, got.entry.ttlLeft(time.Now())); wire != nil {
				return wire
			}
		}

		reply := got.reply.Copy()
		reply.Id, reply.RecursionDesired, reply.Question = query.Id, query.RecursionDesired, query.Question

		return pack(reply)
	}

	if cached != nil {
		return cached
	}

	s.cfg.Log.Debug("no upstream dns server answered", "name", query.Question[0].Name, "err", got.err)

	return pack(new(dns.Msg).SetRcode(query, dns.RcodeServerFailure))
}

// ask asks the upstreams query, or joins the same question already being asked, and caches the answer.
func (s *Server) ask(ctx context.Context, query *dns.Msg, overTCP bool) upstreamAnswer {
	return s.flights.do(flightKey{keyFor(query), overTCP}, func() upstreamAnswer {
		reply, err := s.forward(ctx, query, overTCP)
		if err != nil {
			return upstreamAnswer{err: err}
		}

		return upstreamAnswer{reply: reply, entry: s.cache.put(query, reply, time.Now())}
	})
}

// forward asks the upstream that answered last and, each time an attempt fails or hedgeDelay passes without a reply, the next one too, so a dead upstream or a lost packet costs a fraction of a second, as hedged requests do in "The Tail at Scale".
func (s *Server) forward(ctx context.Context, query *dns.Msg, overTCP bool) (*dns.Msg, error) {
	// A large receive buffer accepts upstreams that overflow the client's size, since the reply is truncated for the client anyway.
	client := &dns.Client{Net: "udp", UDPSize: dns.DefaultMsgSize, Timeout: forwardTimeout}
	if overTCP {
		client.Net = "tcp"
	}

	type result struct {
		reply    *dns.Msg
		upstream int
		err      error
	}

	var attempts sync.WaitGroup
	defer attempts.Wait()

	ctx, cancel := context.WithTimeout(ctx, forwardTimeout)
	defer cancel()

	// Every attempt gets its own socket, so each query leaves from a new random port (RFC 5452); a single upstream is asked twice, as a stub resolver resends over UDP.
	upstreams, first := s.cfg.Upstream, int(s.preferred.Load())
	maxAttempts := max(len(upstreams), 2)
	results := make(chan result, maxAttempts)
	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()

	started, pending := 0, 0
	attempt := func() {
		i := (first + started) % len(upstreams)
		started++
		pending++
		hedge.Reset(hedgeDelay)
		attempts.Go(func() {
			conn, err := client.DialContext(ctx, upstreams[i].String())
			if err != nil {
				results <- result{upstream: i, err: err}

				return
			}

			// miekg/dns honours only the context's deadline, so closing the socket is what stops an attempt that lost the race.
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			asked := query.Copy()
			asked.Id = s.newID()
			reply, _, err := client.ExchangeWithConnContext(ctx, asked, conn)
			stop()
			conn.Close()
			if err == nil && !isReplyTo(reply, asked) {
				err = errOtherQuestion
			}

			results <- result{reply: reply, upstream: i, err: err}
		})
	}

	attempt()
	var errs []error
	for pending > 0 {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				s.preferred.Store(int64(r.upstream))

				return r.reply, nil
			}

			errs = append(errs, r.err)
			if started < maxAttempts && ctx.Err() == nil {
				attempt()
			}
		case <-hedge.C:
			if started < maxAttempts {
				attempt()
			}
		}
	}

	return nil, errors.Join(errs...)
}

// passBlock fills reply with what the upstream answered for a host it blocks: no such name without addresses, otherwise those of the question's family.
func passBlock(reply *dns.Msg, addrs []netip.Addr) *dns.Msg {
	if len(addrs) == 0 {
		reply.Rcode = dns.RcodeNameError

		return reply
	}

	return withAddresses(reply, addrs...)
}

// withAddress makes reply an authoritative answer to its A or AAAA question with ipv4 or ipv6, left empty when that address is invalid or another type is asked for.
func withAddress(reply *dns.Msg, ipv4, ipv6 netip.Addr) *dns.Msg {
	reply.Authoritative = true

	return withAddresses(reply, ipv4, ipv6)
}

// withAddresses answers reply's A or AAAA question with those of addrs in the question's family, and leaves it empty for other types.
func withAddresses(reply *dns.Msg, addrs ...netip.Addr) *dns.Msg {
	question := reply.Question[0]
	header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: answerTTL}
	for _, addr := range addrs {
		switch {
		case question.Qtype == dns.TypeA && addr.Is4():
			reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: net.IP(addr.AsSlice())})
		case question.Qtype == dns.TypeAAAA && addr.Is6():
			reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: header, AAAA: net.IP(addr.AsSlice())})
		}
	}

	return reply
}

// capTTL returns the wire-format reply with no record's TTL above ttl, leaving it as it was if it can't be read.
func capTTL(wire []byte, ttl uint32) []byte {
	reply := new(dns.Msg)
	if reply.Unpack(wire) != nil {
		return wire
	}

	shortenTTLs(reply, ttl)
	reply.Compress = true // As the upstream's was, so it still fits the size it was truncated to.

	return pack(reply)
}

// shortenTTLs lowers every record's TTL in reply above ttl to ttl.
func shortenTTLs(reply *dns.Msg, ttl uint32) {
	for _, section := range [][]dns.RR{reply.Answer, reply.Ns, reply.Extra} {
		for _, rr := range section {
			// An OPT record's TTL field holds flags, not a time (RFC 6891 §6.1.3).
			if header := rr.Header(); header.Rrtype != dns.TypeOPT {
				header.Ttl = min(header.Ttl, ttl)
			}
		}
	}
}

// isReplyTo reports whether reply is about query's question, which RFC 5452 asks a resolver to check before accepting a reply its ID and port match.
func isReplyTo(reply, query *dns.Msg) bool {
	asked := query.Question[0]

	return len(reply.Question) == 1 && reply.Question[0].Qtype == asked.Qtype && reply.Question[0].Qclass == asked.Qclass && strings.EqualFold(reply.Question[0].Name, asked.Name)
}

// pack returns reply in wire format, or a server failure in its place if it can't be packed.
func pack(reply *dns.Msg) []byte {
	if wire, err := reply.Pack(); err == nil {
		return wire
	}

	wire, _ := new(dns.Msg).SetRcode(reply, dns.RcodeServerFailure).Pack()

	return wire
}

// truncate returns the wire-format reply cut to fit size, marked truncated, for a UDP client to retry over TCP.
func truncate(wire []byte, size int) []byte {
	if len(wire) <= size {
		return wire
	}

	reply := new(dns.Msg)
	if reply.Unpack(wire) != nil {
		return wire
	}

	reply.Truncate(size)

	return pack(reply)
}

// rcodeOf returns the response code of the wire-format reply, the low four bits of its fourth byte (RFC 1035 §4.1.1).
func rcodeOf(wire []byte) int {
	return int(wire[3] & 0x0F)
}
