package clients

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
)

var phone = netip.MustParseAddr("10.0.0.23")

func event(action string) activity.Event {
	return activity.Event{Time: time.Now(), Kind: activity.KindHTTP, Action: action, Host: "example.com", Client: activity.Client{IP: phone}}
}

func TestRecordCountsAndGuessesAName(t *testing.T) {
	r, err := New(t.Context(), Config{DB: openDB(t, filepath.Join(t.TempDir(), "silencio.db")), Lookup: func(context.Context, netip.Addr) string { return "phone.lan" }})
	if err != nil {
		t.Fatal(err)
	}

	go r.Run(t.Context())
	r.Record(event(activity.Blocked))
	r.Record(event(activity.Aborted))
	r.Record(event(activity.Rewritten))

	deadline := time.Now().Add(2 * time.Second)
	for r.Name(phone) == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	list := r.List()
	if len(list) != 1 {
		t.Fatalf("List() = %+v, want one device", list)
	}

	got := list[0]
	if got.Name != "phone.lan" || got.NameSource != SourceReverseDNS || got.Blocked != 2 || got.Rewritten != 1 {
		t.Errorf("List()[0] = %+v, want phone.lan guessed, 2 blocked, 1 rewritten", got)
	}
}

func openDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	conn, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	return conn
}

func TestRenameWinsAndSurvivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	conn := openDB(t, path)
	r, _ := New(t.Context(), Config{DB: conn, Lookup: func(context.Context, netip.Addr) string { return "" }})
	if err := r.Rename(t.Context(), phone, " Phone "); err != nil {
		t.Fatal(err)
	}

	conn.Close()

	again, err := New(t.Context(), Config{DB: openDB(t, path)})
	if err != nil {
		t.Fatal(err)
	}

	if got := again.Name(phone); got != "Phone" {
		t.Errorf("Name = %q after restart, want Phone", got)
	}

	if err := again.Rename(t.Context(), phone, ""); err != nil {
		t.Fatal(err)
	}

	if got := again.Name(phone); got != "" {
		t.Errorf("Name = %q after clearing, want empty", got)
	}
}

func TestNotDecryptingNeedsLookupsAndNoRequests(t *testing.T) {
	lookup := func() activity.Event {
		return activity.Event{Time: time.Now(), Kind: activity.KindDNS, Action: activity.Intercepted, Host: "example.com", Client: activity.Client{IP: phone}}
	}
	r, err := New(t.Context(), Config{DB: openDB(t, filepath.Join(t.TempDir(), "silencio.db")), Lookup: func(context.Context, netip.Addr) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}

	for range minLookups - 1 {
		r.Record(lookup())
	}

	if r.List()[0].NotDecrypting {
		t.Error("NotDecrypting after too few lookups, want false")
	}

	r.Record(lookup())
	if !r.List()[0].NotDecrypting {
		t.Errorf("NotDecrypting after %d lookups and no requests, want true", minLookups)
	}

	r.Record(event(activity.Allowed))
	if r.List()[0].NotDecrypting {
		t.Error("NotDecrypting after a decrypted request, want false")
	}
}
