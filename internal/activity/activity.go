// Package activity records what silencio did for each request and DNS lookup, keeps the most recent in memory and streams them to subscribers.
package activity

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// backlogSize is how many events a new subscriber can replay.
const backlogSize = 500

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
	Rule       string    `json:"rule,omitempty"`
	Ruleset    string    `json:"ruleset,omitempty"`
	Removed    int       `json:"removed,omitempty"`
	DurationMs int64     `json:"durationMs"`

	Proto       string        `json:"proto,omitempty"` // The client's HTTP version.
	UserAgent   string        `json:"userAgent,omitempty"`
	Status      int           `json:"status,omitempty"`      // What the client received: the upstream's status, or silencio's own for a blocked request.
	ContentType string        `json:"contentType,omitempty"` // Of the upstream's reply.
	UpstreamMs  int64         `json:"upstreamMs,omitempty"`  // Until the upstream's reply headers arrived.
	SizeBefore  int           `json:"sizeBefore,omitempty"`  // A rewritten response's decoded body size before and after.
	SizeAfter   int           `json:"sizeAfter,omitempty"`
	Applied     []AppliedRule `json:"applied,omitempty"` // The rewrite rules that changed the response.
}

// AppliedRule is a rewrite rule that removed items from a response.
type AppliedRule struct {
	Rule    string `json:"rule"`
	Ruleset string `json:"ruleset"`
	Removed int    `json:"removed"`
}

// Sink receives every event after it has been numbered; implementations must not block.
type Sink interface {
	Record(Event)
}

// Namer says what a client is called, or "" when it has no name.
type Namer interface {
	Name(netip.Addr) string
}

// Log numbers events, keeps the latest in memory and fans them out; it is safe for concurrent use.
type Log struct {
	namer Namer
	sinks []Sink

	mu      sync.Mutex
	nextID  int64
	recent  []Event // Oldest first, at most backlogSize.
	streams map[chan Event]struct{}
}

// New returns a Log that names clients with namer (which may be nil) and passes each event to sinks.
func New(namer Namer, sinks ...Sink) *Log {
	return &Log{namer: namer, sinks: sinks, nextID: 1, streams: map[chan Event]struct{}{}}
}

// Record stamps event with an id, the time if unset and the client's name, then stores and publishes it.
func (l *Log) Record(event Event) {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}

	event.Time = event.Time.UTC()
	if l.namer != nil {
		event.Client.Name = l.namer.Name(event.Client.IP)
	}

	l.mu.Lock()
	event.ID = l.nextID
	l.nextID++
	l.recent = append(l.recent, event)
	if len(l.recent) > backlogSize {
		l.recent = l.recent[len(l.recent)-backlogSize:]
	}

	// A subscriber that can't keep up is dropped; its client reconnects and resumes from the last id it saw.
	for stream := range l.streams {
		select {
		case stream <- event:
		default:
			delete(l.streams, stream)
			close(stream)
		}
	}

	l.mu.Unlock()

	for _, sink := range l.sinks {
		sink.Record(event)
	}
}

// Subscribe returns a channel of the remembered events newer than after, oldest first, followed by live ones until ctx ends or the subscriber falls behind.
func (l *Log) Subscribe(ctx context.Context, after int64) <-chan Event {
	l.mu.Lock()
	defer l.mu.Unlock()

	var backlog []Event
	for _, event := range l.recent {
		if event.ID > after {
			backlog = append(backlog, event)
		}
	}

	stream := make(chan Event, len(backlog)+256)
	for _, event := range backlog {
		stream <- event
	}

	l.streams[stream] = struct{}{}
	context.AfterFunc(ctx, func() {
		l.mu.Lock()
		defer l.mu.Unlock()

		if _, live := l.streams[stream]; live {
			delete(l.streams, stream)
			close(stream)
		}
	})

	return stream
}
