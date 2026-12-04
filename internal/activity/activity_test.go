package activity

import (
	"net/netip"
	"testing"
	"time"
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

	if len(sink.events) != 2 || sink.events[0].ID != 1 || sink.events[1].ID != 2 {
		t.Fatalf("sink got %+v, want ids 1 and 2", sink.events)
	}

	if sink.events[0].Client.Name != "Phone" || sink.events[0].Time.IsZero() {
		t.Errorf("event = %+v, want a name and a time", sink.events[0])
	}
}

func TestSubscribeReplaysThenStreams(t *testing.T) {
	log := New(nil)
	for range 3 {
		log.Record(Event{Host: "example.com", Action: HTTPAllowed})
	}

	stream := log.Subscribe(t.Context(), 1)
	log.Record(Event{Host: "example.com", Action: HTTPBlocked})

	var ids []int64
	for range 3 {
		select {
		case event := <-stream:
			ids = append(ids, event.ID)
		case <-time.After(time.Second):
			t.Fatalf("got ids %v, want 2, 3, 4", ids)
		}
	}

	if ids[0] != 2 || ids[1] != 3 || ids[2] != 4 {
		t.Errorf("ids = %v, want [2 3 4]", ids)
	}
}

func TestBacklogIsBounded(t *testing.T) {
	log := New(nil)
	for range backlogSize + 10 {
		log.Record(Event{Host: "example.com"})
	}

	if got := len(log.Subscribe(t.Context(), 0)); got != backlogSize {
		t.Errorf("replayed %d events, want %d", got, backlogSize)
	}
}

func TestSlowSubscriberIsDropped(t *testing.T) {
	log := New(nil)
	stream := log.Subscribe(t.Context(), 0)
	for range 300 {
		log.Record(Event{Host: "example.com"})
	}

	n := 0
	for range stream {
		n++
	}

	if n == 0 || n >= 300 {
		t.Errorf("drained %d events from a dropped stream, want some but not all", n)
	}
}
