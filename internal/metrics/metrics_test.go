package metrics

import (
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
)

var now = time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)

func newRecorder(t *testing.T, conn *sql.DB) *Recorder {
	t.Helper()

	return New(Config{DB: conn, Location: time.UTC, Log: slog.New(slog.DiscardHandler)})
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

func http(at time.Time, action, host, ip string, removed int) activity.Event {
	return activity.Event{Time: at, Kind: activity.KindHTTP, Action: action, Host: host, Removed: removed, Client: activity.Client{IP: netip.MustParseAddr(ip), Name: "Phone"}}
}

func TestSnapshotCountsByRange(t *testing.T) {
	r := newRecorder(t, openDB(t, filepath.Join(t.TempDir(), "silencio.db")))
	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.Aborted, "example.com", "10.0.0.3", 0))
	r.Record(http(now.Add(-2*time.Hour), activity.Rewritten, "api.example.com", "10.0.0.2", 3))
	r.Record(http(now.Add(-26*time.Hour), activity.Allowed, "api.example.com", "10.0.0.2", 0))
	r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.Forwarded, Host: "example.net"})

	day, err := r.Snapshot(t.Context(), "24h", now)
	if err != nil {
		t.Fatal(err)
	}

	if len(day.Buckets) != 24 || day.Totals.Blocked != 2 || day.Totals.Aborted != 1 || day.Totals.Rewritten != 1 || day.Totals.Removed != 3 || day.Totals.DNSQueries != 1 || day.Totals.Allowed != 0 {
		t.Errorf("24h = %d buckets, totals %+v", len(day.Buckets), day.Totals)
	}

	if last := day.Buckets[23]; last.Blocked != 2 || !last.Start.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("last hourly bucket = %+v, want 2 blocked starting 10:00", last)
	}

	week, _ := r.Snapshot(t.Context(), "7d", now)
	if len(week.Buckets) != 7 || week.Totals.Allowed != 1 || week.Totals.Blocked != 2 || week.Buckets[6].Blocked != 2 || week.Buckets[5].Allowed != 1 {
		t.Errorf("7d = %d buckets, totals %+v, last two %+v", len(week.Buckets), week.Totals, week.Buckets[5:])
	}

	if len(week.TopHosts) != 2 || week.TopHosts[0] != (TopHost{Host: "ads.example.com", Count: 2}) {
		t.Errorf("top hosts = %+v, want ads.example.com first with 2", week.TopHosts)
	}

	if len(week.TopClients) != 2 || week.TopClients[0].IP != "10.0.0.2" || week.TopClients[0].Blocked != 2 || week.TopClients[0].Name != "Phone" {
		t.Errorf("top clients = %+v", week.TopClients)
	}

	if _, err := r.Snapshot(t.Context(), "1y", now); err == nil {
		t.Error("Snapshot(1y) succeeded, want an error")
	}
}

func TestSavedCountsSurviveARestartAndAdd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	conn := openDB(t, path)
	r := newRecorder(t, conn)
	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	conn.Close()

	again := newRecorder(t, openDB(t, path))
	again.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	snap, err := again.Snapshot(t.Context(), "30d", now)
	if err != nil {
		t.Fatal(err)
	}

	if snap.Totals.Blocked != 2 || len(snap.TopHosts) != 1 || snap.TopHosts[0].Count != 2 {
		t.Errorf("after reload: totals %+v, top hosts %+v, want both blocked requests added", snap.Totals, snap.TopHosts)
	}
}

func TestPruneDropsOldHours(t *testing.T) {
	r := newRecorder(t, openDB(t, filepath.Join(t.TempDir(), "silencio.db")))
	r.Record(http(now.Add(-40*24*time.Hour), activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	if err := r.prune(t.Context(), now); err != nil {
		t.Fatal(err)
	}

	var rows int
	if err := r.cfg.DB.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM hour_hosts").Scan(&rows); err != nil || rows != 1 {
		t.Errorf("hour_hosts has %d rows after pruning, want 1 (%v)", rows, err)
	}
}

func TestFailedFlushKeepsCountsForTheNext(t *testing.T) {
	r := newRecorder(t, openDB(t, filepath.Join(t.TempDir(), "silencio.db")))
	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.flush(cancelled); err == nil {
		t.Fatal("flush with a cancelled context succeeded, want an error")
	}

	r.Record(http(now, activity.Blocked, "ads.example.com", "10.0.0.2", 0))
	snap, err := r.Snapshot(t.Context(), "24h", now)
	if err != nil {
		t.Fatal(err)
	}

	if snap.Totals.Blocked != 2 || len(snap.TopClients) != 1 || snap.TopClients[0].Blocked != 2 {
		t.Errorf("after a failed flush: totals %+v, top clients %+v, want both blocked requests kept", snap.Totals, snap.TopClients)
	}
}
