// Package activity records what silencio did for each request and DNS lookup, keeps the most recent in memory and streams them to subscribers.
package activity

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// backlogSize is how many events a subscriber can replay or fall behind by, as many as the live page keeps.
const backlogSize = 2000

// maxText is the most bytes of an event's host, method, path, user agent or content type kept, as others choose them and every kept event holds them.
const maxText = 1024

// Event kinds.
const (
	KindHTTP = "http"
	KindDNS  = "dns"
)

// What silencio did with an HTTP request.
const (
	HTTPBlocked   Action = "blocked"
	HTTPAborted   Action = "aborted"
	HTTPRewritten Action = "rewritten"
	HTTPAllowed   Action = "allowed"
)

// What silencio did with a DNS lookup.
const (
	DNSSteered   Action = "steered"
	DNSForwarded Action = "forwarded"
	DNSDenied    Action = "denied"   // A rule blocks the whole host, so the answer has no usable address.
	DNSBypassed  Action = "bypassed" // An intercepted host looked up by a device bypassing silencio, so it was forwarded.
	DNSFailed    Action = "failed"
)

// Action is what silencio did for an event; the HTTP actions are for Kind HTTP and the DNS actions for Kind DNS.
type Action string

// Client is the device an event came from.
type Client struct {
	IP   netip.Addr `json:"ip"`
	Name string     `json:"name,omitempty"`
}

// Event is one thing silencio did; fields that don't apply to its kind are left empty.
type Event struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"`
	Client     Client    `json:"client"`
	Host       string    `json:"host"`
	Action     Action    `json:"action"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"` // Without the query string.
	QType      string    `json:"qtype,omitempty"`
	Rule       string    `json:"rule,omitempty"` // The rule that decided the request or denied the lookup, a blocking rule or an exception; empty if none did.
	Ruleset    string    `json:"ruleset,omitempty"`
	Removed    int       `json:"removed,omitempty"`
	DurationMs int64     `json:"durationMs"`

	Proto        string        `json:"proto,omitempty"` // The client's HTTP version.
	UserAgent    string        `json:"userAgent,omitempty"`
	Status       int           `json:"status,omitempty"`      // What the client received: the upstream's status, or silencio's own for a blocked request.
	ContentType  string        `json:"contentType,omitempty"` // Of the upstream's reply.
	UpstreamMs   int64         `json:"upstreamMs,omitempty"`  // Until the upstream's reply headers arrived.
	SizeBefore   int           `json:"sizeBefore,omitempty"`  // A rewritten response's decoded body size before and after.
	SizeAfter    int           `json:"sizeAfter,omitempty"`
	RewriteRules []RewriteRule `json:"rewriteRules,omitempty"` // The rewrite rules run on the response, in order.
}

// RewriteRule is a rewrite rule run on a response and how many items it removed, which may be none.
type RewriteRule struct {
	Rule    string `json:"rule"`
	Ruleset string `json:"ruleset"`
	Removed int    `json:"removed"`
	Failed  bool   `json:"failed,omitempty"` // The rule couldn't edit the body, so the original went out.
}

// Sink receives every event after it has been numbered; implementations must not block.
type Sink interface {
	Record(Event)
}

// Namer says what a client is called, or "" when it has no name.
type Namer interface {
	Name(netip.Addr) string
}

// Log numbers events, keeps the latest and wakes subscribers to read them; it is safe for concurrent use, and recorders share no lock.
type Log struct {
	namer Namer
	sinks []Sink

	lastID      atomic.Int64 // The latest id given out; adding one claims the next, as the LMAX Disruptor claims ring slots.
	recent      ring
	subscribers atomic.Pointer[[]*Subscription] // Copied on write, so Record reads them without a lock.
	subscribing sync.Mutex                      // Serialises those writes.
}

// Subscription reads a Log's events from where it last stopped, so a burst costs one wake-up; Read must not be called concurrently.
type Subscription struct {
	log   *Log
	next  int64         // The id of the next event to read.
	ready chan struct{} // Holds one signal when events may be waiting; more are dropped, as one read takes them all.
}

// New returns a Log that names clients with namer (which may be nil) and passes each event to sinks.
func New(namer Namer, sinks ...Sink) *Log {
	l := &Log{namer: namer, sinks: sinks}
	l.subscribers.Store(&[]*Subscription{})

	return l
}

// Record stamps event with an id, the time if unset and the client's name, then stores it, wakes subscribers and passes it to the sinks.
func (l *Log) Record(event Event) {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}

	event.Time = event.Time.UTC()
	event.Host, event.Method, event.Path = cut(event.Host), cut(event.Method), cut(event.Path)
	event.UserAgent, event.ContentType = cut(event.UserAgent), cut(event.ContentType)
	if l.namer != nil {
		event.Client.Name = l.namer.Name(event.Client.IP)
	}

	event.ID = l.lastID.Add(1)
	l.recent.store(event)
	for _, sub := range *l.subscribers.Load() {
		sub.wake()
	}

	for _, sink := range l.sinks {
		sink.Record(event)
	}
}

// Subscribe returns a Subscription that reads the remembered events newer than after and then each new one, until ctx ends.
func (l *Log) Subscribe(ctx context.Context, after int64) *Subscription {
	s := &Subscription{log: l, next: after + 1, ready: make(chan struct{}, 1)}
	s.wake()
	l.subscribe(s)
	context.AfterFunc(ctx, func() { l.unsubscribe(s) })

	return s
}

// Ready receives when events may be waiting to be read.
func (s *Subscription) Ready() <-chan struct{} {
	return s.ready
}

// Read appends the events not read yet to events, oldest first, without waiting; a reader more than backlogSize behind skips ahead.
func (s *Subscription) Read(events []Event) []Event {
	last := s.log.lastID.Load()
	for s.next = max(s.next, last-backlogSize+1); s.next <= last; s.next++ {
		event, ok := s.log.recent.load(s.next)
		if !ok {
			break // Not stored yet, so read after its recorder's wake-up, or overwritten, so skipped by the next read.
		}

		events = append(events, event)
	}

	return events
}

// subscribe adds s to the subscribers Record wakes.
func (l *Log) subscribe(s *Subscription) {
	l.subscribing.Lock()
	defer l.subscribing.Unlock()

	subs := append(slices.Clone(*l.subscribers.Load()), s)
	l.subscribers.Store(&subs)
}

// unsubscribe removes s from the subscribers.
func (l *Log) unsubscribe(s *Subscription) {
	l.subscribing.Lock()
	defer l.subscribing.Unlock()

	subs := slices.DeleteFunc(slices.Clone(*l.subscribers.Load()), func(other *Subscription) bool { return other == s })
	l.subscribers.Store(&subs)
}

// wake signals that events may be waiting, unless a signal already is.
func (s *Subscription) wake() {
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// cut returns a copy of text's first maxText bytes, ending before a split character, or text itself if it is no longer, so a kept event never pins a long string.
func cut(text string) string {
	if len(text) <= maxText {
		return text
	}

	end := maxText
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}

	return strings.Clone(text[:end])
}
