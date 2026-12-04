package dnsserver

import (
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	cacheCapacity  = 10_000
	maxTTL         = time.Hour        // As CoreDNS's cache plugin caps answers.
	maxNegativeTTL = 30 * time.Minute // And denials.
	staleFor       = time.Hour        // How long an expired answer is kept to use when no upstream answers (RFC 8767).
	staleTTL       = 30               // The TTL a stale answer is served with, as RFC 8767 recommends.
	refreshAt      = 10               // A popular answer is refreshed in the background once this percentage of its TTL is left, as Unbound's prefetch.
)

// cacheKey identifies a question; the DO and CD bits change what an upstream answers, so they are part of it, as in CoreDNS.
type cacheKey struct {
	name          string
	qtype, qclass uint16
	do, cd        bool
}

func keyFor(query *dns.Msg) cacheKey {
	q := query.Question[0]
	opt := query.IsEdns0()

	return cacheKey{name: strings.ToLower(q.Name), qtype: q.Qtype, qclass: q.Qclass, do: opt != nil && opt.Do(), cd: query.CheckingDisabled}
}

type cacheEntry struct {
	reply      *dns.Msg // The upstream's reply without its OPT record; never modified.
	stored     time.Time
	ttl        time.Duration
	refreshing bool
}

// cache holds upstream replies until their TTL runs out, and for staleFor after; its zero value is empty and ready to use, and it is safe for concurrent use.
type cache struct {
	mu      sync.Mutex
	entries map[cacheKey]*cacheEntry
}

// get returns the reply cached for query, made for query and aged to now, and whether it is still fresh; refresh is true for exactly one caller once a fresh reply nears expiry.
func (c *cache) get(query *dns.Msg, now time.Time) (reply *dns.Msg, fresh, refresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := keyFor(query)
	e := c.entries[key]
	if e == nil {
		return nil, false, false
	}

	left := e.ttl - now.Sub(e.stored)
	if left <= -staleFor {
		delete(c.entries, key)

		return nil, false, false
	}

	ttl := uint32(staleTTL)
	if fresh = left > 0; fresh {
		ttl = uint32(math.Ceil(left.Seconds()))
		refresh = !e.refreshing && left*100 <= e.ttl*refreshAt
		e.refreshing = e.refreshing || refresh
	}

	reply = e.reply.Copy()
	reply.Id, reply.RecursionDesired, reply.Question = query.Id, query.RecursionDesired, slices.Clone(query.Question)
	for _, section := range [][]dns.RR{reply.Answer, reply.Ns, reply.Extra} {
		for _, rr := range section {
			rr.Header().Ttl = ttl
		}
	}

	// The client gets an OPT record only if it sent one (RFC 6891).
	if opt := query.IsEdns0(); opt != nil {
		reply.SetEdns0(dns.DefaultMsgSize, opt.Do())
	}

	return reply, fresh, refresh
}

// put stores reply as the answer to query if it can be cached: a whole answer or a denial with an SOA record (RFC 2308), for its lowest TTL; when the cache is full a random entry makes room, as in CoreDNS.
func (c *cache) put(query, reply *dns.Msg, now time.Time) {
	ttl, ok := cacheTTL(reply)
	if !ok {
		return
	}

	stored := reply.Copy()
	stored.Extra = slices.DeleteFunc(stored.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })

	c.mu.Lock()
	defer c.mu.Unlock()

	key := keyFor(query)
	if c.entries == nil {
		c.entries = map[cacheKey]*cacheEntry{}
	}

	if _, replacing := c.entries[key]; !replacing && len(c.entries) >= cacheCapacity {
		for victim := range c.entries {
			delete(c.entries, victim)

			break
		}
	}

	c.entries[key] = &cacheEntry{reply: stored, stored: now, ttl: ttl}
}

// cacheTTL returns how long reply may be cached, and false for replies that must not be: failures, truncated replies and denials without an SOA.
func cacheTTL(reply *dns.Msg) (time.Duration, bool) {
	if reply.Truncated || reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return 0, false
	}

	if reply.Rcode == dns.RcodeSuccess && len(reply.Answer) > 0 {
		lowest := uint32(maxTTL.Seconds())
		for _, section := range [][]dns.RR{reply.Answer, reply.Ns, reply.Extra} {
			for _, rr := range section {
				if rr.Header().Rrtype != dns.TypeOPT {
					lowest = min(lowest, rr.Header().Ttl)
				}
			}
		}

		return time.Duration(lowest) * time.Second, lowest > 0
	}

	for _, rr := range reply.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			lowest := min(soa.Hdr.Ttl, soa.Minttl, uint32(maxNegativeTTL.Seconds()))

			return time.Duration(lowest) * time.Second, lowest > 0
		}
	}

	return 0, false
}
