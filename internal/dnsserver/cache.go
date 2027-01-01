package dnsserver

import (
	"encoding/binary"
	"errors"
	"hash/maphash"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/technoamaniac/silencio/internal/limits"
)

const (
	cacheShards    = 256              // As in CoreDNS, so a write copies only a small map.
	maxTTL         = time.Hour        // As CoreDNS's cache plugin caps answers.
	maxNegativeTTL = 30 * time.Minute // And denials.
	staleFor       = time.Hour        // How long an expired answer is kept to use when no upstream answers (RFC 8767).
	staleTTL       = 30               // The TTL a stale answer is served with, as RFC 8767 recommends.
	refreshAt      = 10               // A popular answer is refreshed in the background once this percentage of its TTL is left, as Unbound's prefetch.
	headerLen      = 12               // The fixed DNS header (RFC 1035 §4.1.1).
	optLen         = 11               // An OPT record without options, as appendOPT adds.
)

var errMalformed = errors.New("malformed dns message")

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

// cacheEntry is an upstream reply in wire format, as dnsdist's packet cache keeps them, so answering is one copy and a few writes.
type cacheEntry struct {
	wire       []byte   // The reply packed without its OPT record; never modified.
	nameEnd    int      // Where in wire the question's name ends.
	ttls       []uint16 // Where in wire each record's TTL is.
	stored     time.Time
	ttl        time.Duration
	refreshing atomic.Bool
}

// cacheShard is one part of the cache, its entries copied on write so lookups take no lock.
type cacheShard struct {
	entries atomic.Pointer[map[cacheKey]*cacheEntry] // Never modified once stored.
	writing sync.Mutex                               // Serialises the writers that replace entries.
}

// cache holds upstream replies until their TTL runs out, and for staleFor after; it is safe for concurrent use.
type cache struct {
	seed   maphash.Seed // Random, so no one can choose names that crowd one shard.
	shards [cacheShards]cacheShard
}

func newCache() *cache {
	c := &cache{seed: maphash.MakeSeed()}
	for i := range c.shards {
		c.shards[i].entries.Store(&map[cacheKey]*cacheEntry{})
	}

	return c
}

// get returns the reply cached for query in wire format, made for it and aged to now, whether it is fresh, and whether this caller, alone, should refresh it.
func (c *cache) get(query *dns.Msg, now time.Time) (reply []byte, fresh, refresh bool) {
	key := keyFor(query)
	e := (*c.shard(key).entries.Load())[key]
	if e == nil {
		return nil, false, false
	}

	left := e.ttl - now.Sub(e.stored)
	if left <= -staleFor {
		return nil, false, false
	}

	ttl := uint32(staleTTL)
	if fresh = left > 0; fresh {
		ttl = e.ttlLeft(now)
		refresh = left*100 <= e.ttl*refreshAt && e.refreshing.CompareAndSwap(false, true)
	}

	reply = e.replyTo(query, ttl)
	if reply == nil {
		return nil, false, false
	}

	return reply, fresh, refresh
}

// put stores reply as the answer to query if it can be cached: a whole answer or a denial with an SOA record (RFC 2308), for its lowest TTL, returning its entry or nil; when a shard is full a random entry makes room, as in CoreDNS.
func (c *cache) put(query, reply *dns.Msg, now time.Time) *cacheEntry {
	ttl, ok := cacheTTL(reply)
	if !ok {
		return nil
	}

	stored := reply.Copy()
	stored.Extra = slices.DeleteFunc(stored.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	stored.Compress = true

	wire, err := stored.Pack()
	if err != nil {
		return nil
	}

	nameEnd, ttls, err := ttlOffsets(wire)
	if err != nil {
		return nil
	}

	key := keyFor(query)
	shard := c.shard(key)
	shard.writing.Lock()
	defer shard.writing.Unlock()

	entries := maps.Clone(*shard.entries.Load())
	if _, replacing := entries[key]; !replacing && len(entries) >= limits.DNSAnswers/cacheShards {
		for victim := range entries {
			delete(entries, victim)

			break
		}
	}

	e := &cacheEntry{wire: wire, nameEnd: nameEnd, ttls: ttls, stored: now, ttl: ttl}
	entries[key] = e
	shard.entries.Store(&entries)

	return e
}

// shard returns the shard that holds key.
func (c *cache) shard(key cacheKey) *cacheShard {
	return &c.shards[maphash.Comparable(c.seed, key)%cacheShards]
}

// ttlLeft returns the TTL of the entry's records at now, rounded up to a whole second.
func (e *cacheEntry) ttlLeft(now time.Time) uint32 {
	return uint32(math.Ceil((e.ttl - now.Sub(e.stored)).Seconds()))
}

// replyTo returns a copy of the cached reply made for query, with every TTL set to ttl, or nil if query's question doesn't fit.
func (e *cacheEntry) replyTo(query *dns.Msg, ttl uint32) []byte {
	reply := make([]byte, len(e.wire), len(e.wire)+optLen)
	copy(reply, e.wire)

	// The client's id and RD bit, the lowest bit of the third byte.
	binary.BigEndian.PutUint16(reply, query.Id)
	reply[2] &^= 1
	if query.RecursionDesired {
		reply[2] |= 1
	}

	// The question as the client wrote it, so one that varies the case of names (DNS 0x20) sees its own; it packs to the cached one's length.
	end, err := dns.PackDomainName(query.Question[0].Name, reply, headerLen, nil, false)
	if err != nil || end != e.nameEnd {
		return nil
	}

	for _, at := range e.ttls {
		binary.BigEndian.PutUint32(reply[at:], ttl)
	}

	// The client gets an OPT record only if it sent one (RFC 6891).
	if opt := query.IsEdns0(); opt != nil {
		reply = appendOPT(reply, opt.Do())
	}

	return reply
}

// appendOPT adds an OPT record without options to the wire-format msg (RFC 6891 §6.1.2), with silencio's UDP size and the DO bit if do.
func appendOPT(msg []byte, do bool) []byte {
	var flags byte
	if do {
		flags = 0x80
	}

	size := uint16(dns.DefaultMsgSize)
	msg = append(msg, 0, 0, byte(dns.TypeOPT), byte(size>>8), byte(size), 0, 0, flags, 0, 0, 0)
	binary.BigEndian.PutUint16(msg[10:], binary.BigEndian.Uint16(msg[10:])+1) // ARCOUNT

	return msg
}

// ttlOffsets returns where the wire-format msg's question name ends and where each record's TTL is, walking it as RFC 1035 §4.1 lays it out.
func ttlOffsets(msg []byte) (nameEnd int, ttls []uint16, err error) {
	if len(msg) < headerLen || len(msg) > math.MaxUint16 {
		return 0, nil, errMalformed
	}

	if questions := binary.BigEndian.Uint16(msg[4:]); questions != 1 {
		return 0, nil, errMalformed
	}

	_, nameEnd, err = dns.UnpackDomainName(msg, headerLen)
	if err != nil {
		return 0, nil, err
	}

	at := nameEnd + 4 // Type and class.
	records := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	ttls = make([]uint16, 0, records)
	for range records {
		_, end, err := dns.UnpackDomainName(msg, at)
		if err != nil {
			return 0, nil, err
		}

		// After the name: type (2), class (2), TTL (4) and the data's length (2), then the data.
		if end+10 > len(msg) {
			return 0, nil, errMalformed
		}

		ttls = append(ttls, uint16(end+4))
		at = end + 10 + int(binary.BigEndian.Uint16(msg[end+8:]))
	}

	if at != len(msg) {
		return 0, nil, errMalformed
	}

	return nameEnd, ttls, nil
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
