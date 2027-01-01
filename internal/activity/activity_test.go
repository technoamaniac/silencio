package activity

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/technoamaniac/silencio/internal/limits"
)

type fakeNamer struct{}

func (fakeNamer) Name(netip.Addr) string { return "Phone" }

type collect struct{ events []Event }

func (c *collect) Record(e Event) { c.events = append(c.events, e) }

func TestRecordNumbersNamesAndForwards(t *testing.T) {
	sink := &collect{}
	log := New(fakeNamer{}, sink)
	log.Record(Event{Kind: KindHTTP, Host: "example.com", Action: HTTPBlocked})
	log.Record(Event{Kind: KindDNS, Host: "example.net", Action: DNSForwarded})
	log.Record(Event{Kind: KindHTTP, Host: "example.com", Action: HTTPAllowed, Path: "/" + strings.Repeat("é", limits.EventText), UserAgent: strings.Repeat("a", 1<<20)})

	if len(sink.events) != 3 || sink.events[0].ID != 1 || sink.events[1].ID != 2 || sink.events[2].ID != 3 {
		t.Fatalf("sink got %d events, want ids 1, 2 and 3", len(sink.events))
	}

	if sink.events[0].Client.Name != "Phone" || sink.events[0].Time.IsZero() {
		t.Errorf("event = %+v, want a name and a time", sink.events[0])
	}

	if long := sink.events[2]; len(long.Path) != limits.EventText-1 || !utf8.ValidString(long.Path) || len(long.UserAgent) != limits.EventText || long.Host != "example.com" {
		t.Errorf("event with a long path and user agent kept %d and %d bytes (valid UTF-8: %v), want %d and %d, cut between characters", len(long.Path), len(long.UserAgent), utf8.ValidString(long.Path), limits.EventText-1, limits.EventText)
	}
}

func TestSubscribe(t *testing.T) {
	tests := []struct {
		name     string
		before   int   // Events recorded before subscribing.
		after    int64 // Where the subscriber resumes.
		between  int   // Events recorded after subscribing, before the first read.
		wantIDs  []int64
		wantSize int // When set, how many events the read returns instead of wantIDs.
	}{
		{name: "replays then streams", before: 3, after: 1, between: 1, wantIDs: []int64{2, 3, 4}},
		{name: "nothing new", before: 2, after: 2, wantIDs: nil},
		{name: "backlog is bounded", before: limits.LiveFeedEvents + 10, wantSize: limits.LiveFeedEvents},
		{name: "a reader far behind skips to the oldest kept", between: limits.LiveFeedEvents + 5, wantSize: limits.LiveFeedEvents},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := New(nil)
			for range tt.before {
				log.Record(Event{Host: "example.com"})
			}

			sub := log.Subscribe(t.Context(), tt.after)
			for range tt.between {
				log.Record(Event{Host: "example.com"})
			}

			waitReady(t, sub)
			got := sub.Read(nil)
			if tt.wantSize > 0 {
				if len(got) != tt.wantSize || got[len(got)-1].ID != log.lastID.Load() {
					t.Errorf("Read() returned %d events, want the latest %d", len(got), tt.wantSize)
				}

				return
			}

			var ids []int64
			for _, event := range got {
				ids = append(ids, event.ID)
			}

			if !slices.Equal(ids, tt.wantIDs) {
				t.Errorf("Read() ids = %v, want %v", ids, tt.wantIDs)
			}
		})
	}
}

func TestSubscriptionWakesOnceForABurst(t *testing.T) {
	log := New(nil)
	sub := log.Subscribe(t.Context(), 0)
	waitReady(t, sub)

	for range 100 {
		log.Record(Event{Host: "example.com"})
	}

	waitReady(t, sub)
	if got := len(sub.Read(nil)); got != 100 {
		t.Fatalf("Read() after a burst returned %d events, want 100", got)
	}

	select {
	case <-sub.Ready():
		if got := sub.Read(nil); len(got) != 0 {
			t.Errorf("a second wake-up read %d events, want none", len(got))
		}
	default:
	}
}

func TestSubscriptionEndsWithItsContext(t *testing.T) {
	log := New(nil)
	ctx, cancel := context.WithCancel(t.Context())
	log.Subscribe(ctx, 0)
	cancel()

	deadline := time.Now().Add(time.Second)
	for {
		n := len(*log.subscribers.Load())
		if n == 0 {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("%d subscribers left after their context ended, want 0", n)
		}

		time.Sleep(time.Millisecond)
	}
}

// waitReady waits for sub to be woken.
func waitReady(t *testing.T, sub *Subscription) {
	t.Helper()

	select {
	case <-sub.Ready():
	case <-time.After(time.Second):
		t.Fatal("subscription was not woken")
	}
}
