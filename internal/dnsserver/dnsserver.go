// Package dnsserver answers DNS for intercepted hosts with silencio's own address and forwards every other query upstream.
package dnsserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/iprange"
)

const (
	// answerTTL is short so that clients notice soon when silencio stops intercepting a host.
	answerTTL      = 60
	forwardTimeout = 2 * time.Second
)

// Domains reports whether silencio intercepts a host.
type Domains interface {
	Contains(host string) bool
}

// Recorder is told about every lookup; it must not block.
type Recorder interface {
	Record(activity.Event)
}

// Config holds the addresses silencio answers with, where IPv6 may be invalid to leave AAAA answers empty, and the servers other queries go to, where none means refusing them; Recorder may be nil.
type Config struct {
	Domains        Domains
	IPv4           netip.Addr
	IPv6           netip.Addr
	Upstream       []netip.AddrPort
	Recorder       Recorder
	AllowedClients iprange.Set // The only source addresses answered; empty answers everyone.
	Log            *slog.Logger
}

// Server is the DNS server devices are pointed at; it is safe for concurrent use.
type Server struct {
	cfg Config
}

// New returns a Server for cfg.
func New(cfg Config) *Server {
	return &Server{cfg: cfg}
}

// Serve answers queries on packetConn (UDP) and listener (TCP) until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, packetConn net.PacketConn, listener net.Listener) error {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) { s.answer(ctx, w, query) })
	servers := []*dns.Server{
		{PacketConn: packetConn, Handler: handler},
		{Listener: listener, Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second},
	}

	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() { errs <- server.ActivateAndServe() }()
	}

	var err error
	stopped := 0
	select {
	case <-ctx.Done():
	case err = <-errs:
		stopped++
	}

	// Closing the sockets stops both servers, even one that hasn't finished starting.
	packetConn.Close()
	listener.Close()
	for ; stopped < len(servers); stopped++ {
		<-errs
	}

	if ctx.Err() != nil {
		return nil
	}

	return err
}

// answer replies with silencio's address for intercepted hosts and with no records for their HTTPS and SVCB, so clients can't switch to ECH, and forwards everything else.
func (s *Server) answer(ctx context.Context, w dns.ResponseWriter, query *dns.Msg) {
	// Others get no reply at all, as dnsmasq's --local-service, so silencio can't be used to amplify floods of spoofed queries.
	client, _ := netip.ParseAddrPort(w.RemoteAddr().String())
	if len(s.cfg.AllowedClients) > 0 && !s.cfg.AllowedClients.Contains(client.Addr()) {
		return
	}

	reply := new(dns.Msg)
	reply.SetReply(query)

	if len(query.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(reply)

		return
	}

	start := time.Now()
	question := query.Question[0]
	name := strings.TrimSuffix(strings.ToLower(question.Name), ".")
	action := activity.Forwarded
	switch {
	case question.Qclass == dns.ClassINET && s.cfg.Domains.Contains(name):
		action = activity.Intercepted
		reply.Authoritative = true
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: answerTTL}
		switch {
		case question.Qtype == dns.TypeA && s.cfg.IPv4.IsValid():
			reply.Answer = append(reply.Answer, &dns.A{Hdr: header, A: net.IP(s.cfg.IPv4.AsSlice())})
		case question.Qtype == dns.TypeAAAA && s.cfg.IPv6.IsValid():
			reply.Answer = append(reply.Answer, &dns.AAAA{Hdr: header, AAAA: net.IP(s.cfg.IPv6.AsSlice())})
		}

	case len(s.cfg.Upstream) == 0:
		reply.Rcode = dns.RcodeRefused

	default:
		reply = s.forward(ctx, w, query)
	}

	if err := w.WriteMsg(reply); err != nil && !errors.Is(err, net.ErrClosed) {
		s.cfg.Log.Debug("could not write dns reply", "name", name, "err", err)
	}

	if s.cfg.Recorder == nil {
		return
	}

	if reply.Rcode == dns.RcodeServerFailure || reply.Rcode == dns.RcodeRefused {
		action = activity.Failed
	}

	event := activity.Event{Time: start, Kind: activity.KindDNS, Host: name, Action: action, QType: dns.TypeToString[question.Qtype], DurationMs: time.Since(start).Milliseconds()}
	if client.IsValid() {
		event.Client.IP = client.Addr()
	}

	s.cfg.Recorder.Record(event)
}

// forward asks each upstream in turn over the client's transport, so a UDP client gets a truncated answer and retries over TCP itself, as CoreDNS's forward plugin does.
func (s *Server) forward(ctx context.Context, w dns.ResponseWriter, query *dns.Msg) *dns.Msg {
	_, overTCP := w.RemoteAddr().(*net.TCPAddr)
	// A large receive buffer accepts upstreams that overflow the client's size, since the reply is truncated for the client below anyway.
	client := &dns.Client{Net: "udp", UDPSize: dns.DefaultMsgSize, Timeout: forwardTimeout}
	if overTCP {
		client.Net = "tcp"
	}

	var errs []error
	for _, server := range s.cfg.Upstream {
		reply, _, err := client.ExchangeContext(ctx, query, server.String())
		if err != nil {
			errs = append(errs, err)

			continue
		}

		if !overTCP {
			size := dns.MinMsgSize
			if opt := query.IsEdns0(); opt != nil {
				size = int(opt.UDPSize())
			}

			reply.Truncate(size)
		}

		return reply
	}

	s.cfg.Log.Debug("no upstream dns server answered", "name", query.Question[0].Name, "err", errors.Join(errs...))

	return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
}
