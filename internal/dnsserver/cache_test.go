package dnsserver

import (
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/limits"
)

// upstreamReply returns an upstream reply to an A query for example.net with rcode and records.
func upstreamReply(rcode int, records ...dns.RR) *dns.Msg {
	m := new(dns.Msg).SetRcode(new(dns.Msg).SetQuestion("example.net.", dns.TypeA), rcode)
	for _, rr := range records {
		if _, ok := rr.(*dns.SOA); ok {
			m.Ns = append(m.Ns, rr)
		} else {
			m.Answer = append(m.Answer, rr)
		}
	}

	return m
}

func aRecord(ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: "example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(192, 0, 2, 1)}
}

func soaRecord(ttl, minTTL uint32) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: "net.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl}, Ns: "ns.net.", Mbox: "admin.net.", Minttl: minTTL}
}

func TestCache(t *testing.T) {
	truncated := upstreamReply(dns.RcodeSuccess, aRecord(60))
	truncated.Truncated = true
	tests := []struct {
		name        string
		reply       *dns.Msg
		age         time.Duration // Between put and get.
		query       *dns.Msg      // Defaults to an A query for example.net.
		wantCached  bool
		wantFresh   bool
		wantTTL     uint32
		wantRefresh bool
	}{
		{name: "answer counts down", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), age: 20 * time.Second, wantCached: true, wantFresh: true, wantTTL: 40},
		{name: "lowest TTL wins", reply: upstreamReply(dns.RcodeSuccess, aRecord(60), aRecord(30)), wantCached: true, wantFresh: true, wantTTL: 30},
		{name: "TTL capped at an hour", reply: upstreamReply(dns.RcodeSuccess, aRecord(86400)), wantCached: true, wantFresh: true, wantTTL: 3600},
		{name: "refreshed near expiry", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), age: 55 * time.Second, wantCached: true, wantFresh: true, wantTTL: 5, wantRefresh: true},
		{name: "stale after expiry", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), age: 61 * time.Second, wantCached: true, wantTTL: staleTTL},
		{name: "dropped once stale too long", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), age: time.Minute + staleFor},
		{name: "name error for the SOA minimum", reply: upstreamReply(dns.RcodeNameError, soaRecord(300, 60)), wantCached: true, wantFresh: true, wantTTL: 60},
		{name: "no data for the SOA TTL", reply: upstreamReply(dns.RcodeSuccess, soaRecord(30, 60)), wantCached: true, wantFresh: true, wantTTL: 30},
		{name: "denial without SOA not cached", reply: upstreamReply(dns.RcodeNameError)},
		{name: "failure not cached", reply: upstreamReply(dns.RcodeServerFailure)},
		{name: "truncated not cached", reply: truncated},
		{name: "zero TTL not cached", reply: upstreamReply(dns.RcodeSuccess, aRecord(0))},
		{name: "other type misses", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), query: new(dns.Msg).SetQuestion("example.net.", dns.TypeAAAA)},
		{name: "DO bit misses", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), query: new(dns.Msg).SetQuestion("example.net.", dns.TypeA).SetEdns0(1232, true)},
		{name: "made for the new query", reply: upstreamReply(dns.RcodeSuccess, aRecord(60)), query: new(dns.Msg).SetQuestion("EXAMPLE.net.", dns.TypeA).SetEdns0(1232, false), wantCached: true, wantFresh: true, wantTTL: 60},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stored := time.Now()
			query := tt.query
			if query == nil {
				query = new(dns.Msg).SetQuestion("example.net.", dns.TypeA)
			}

			query.Id, query.RecursionDesired = 4242, !query.RecursionDesired
			c := newCache()
			c.put(new(dns.Msg).SetQuestion("example.net.", dns.TypeA), tt.reply, stored)

			wire, fresh, refresh := c.get(query, stored.Add(tt.age))
			if (wire != nil) != tt.wantCached || fresh != tt.wantFresh || refresh != tt.wantRefresh {
				t.Fatalf("get = cached %t, fresh %t, refresh %t, want %t, %t, %t", wire != nil, fresh, refresh, tt.wantCached, tt.wantFresh, tt.wantRefresh)
			}

			if wire == nil {
				return
			}

			got := unpack(t, wire)

			for _, rr := range slices.Concat(got.Answer, got.Ns) {
				if rr.Header().Ttl != tt.wantTTL {
					t.Errorf("TTL of %s = %d, want %d", rr, rr.Header().Ttl, tt.wantTTL)
				}
			}

			if got.Id != query.Id || got.RecursionDesired != query.RecursionDesired || !slices.Equal(got.Question, query.Question) || (got.IsEdns0() == nil) != (query.IsEdns0() == nil) {
				t.Errorf("reply id %d, RD %t, question %v, OPT %v, want the query's %d, %t, %v, OPT only if it sent one",
					got.Id, got.RecursionDesired, got.Question, got.IsEdns0(), query.Id, query.RecursionDesired, query.Question)
			}

			if _, _, again := c.get(query, stored.Add(tt.age)); again {
				t.Error("second get also asked for a refresh, want one refresh per entry")
			}
		})
	}

	t.Run("full cache makes room", func(t *testing.T) {
		c := newCache()
		for i := range 4 * limits.DNSAnswers { // Enough that every shard fills.
			name := fmt.Sprintf("n%d.example.net.", i)
			c.put(new(dns.Msg).SetQuestion(name, dns.TypeA), upstreamReply(dns.RcodeSuccess, aRecord(60)), time.Now())
		}

		total := 0
		for i := range c.shards {
			if n := len(*c.shards[i].entries.Load()); n > limits.DNSAnswers/cacheShards {
				t.Fatalf("shard %d holds %d entries, want at most %d", i, n, limits.DNSAnswers/cacheShards)
			}

			total += len(*c.shards[i].entries.Load())
		}

		if total != limits.DNSAnswers/cacheShards*cacheShards {
			t.Errorf("entries = %d, want every shard full, %d", total, limits.DNSAnswers/cacheShards*cacheShards)
		}
	})
}

func TestTTLOffsets(t *testing.T) {
	reply := upstreamReply(dns.RcodeSuccess, aRecord(60), aRecord(60))
	reply.Compress = true
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		msg      []byte
		wantTTLs int
		wantErr  bool
	}{
		{name: "compressed answers", msg: wire, wantTTLs: 2},
		{name: "short header", msg: wire[:5], wantErr: true},
		{name: "cut in a record", msg: wire[:len(wire)-2], wantErr: true},
		{name: "trailing bytes", msg: append(slices.Clone(wire), 0), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ttls, err := ttlOffsets(tt.msg)
			if (err != nil) != tt.wantErr || len(ttls) != tt.wantTTLs {
				t.Fatalf("ttlOffsets() = %d TTLs, error %v, want %d, error %t", len(ttls), err, tt.wantTTLs, tt.wantErr)
			}

			for _, at := range ttls {
				if ttl := binary.BigEndian.Uint32(tt.msg[at:]); ttl != 60 {
					t.Errorf("TTL at %d = %d, want 60", at, ttl)
				}
			}
		})
	}
}

// unpack returns the wire-format msg parsed.
func unpack(t *testing.T, wire []byte) *dns.Msg {
	t.Helper()

	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		t.Fatalf("unpacking reply: %v", err)
	}

	return msg
}
