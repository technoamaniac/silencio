package recorder

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

var now = time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)

func openDB(t *testing.T, path string) *db.Client {
	t.Helper()

	conn, err := db.New(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	return conn
}

func newRecorder(t *testing.T, conn *db.Client) *Recorder {
	t.Helper()

	return New(conn, slog.New(slog.DiscardHandler))
}

func http(at time.Time, action activity.Action, host, ip string, removed int) activity.Event {
	return activity.Event{Time: at, Kind: activity.KindHTTP, Action: action, Host: host, Removed: removed, Client: activity.Client{IP: netip.MustParseAddr(ip)}}
}

// saved returns the value saved for the hour, name and key, or 0.
func saved(t *testing.T, conn *db.Client, hour int64, name, key string) int64 {
	t.Helper()

	rows, err := conn.Metrics.GetMetrics(t.Context(), &db.GetMetricsInput{First: hour, Last: hour, Names: []string{name}})
	if err != nil {
		t.Fatal(err)
	}

	for _, row := range rows {
		if row.Key == key {
			return row.Value
		}
	}

	return 0
}

func TestRecordAndFlush(t *testing.T) {
	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	r := newRecorder(t, conn)
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.HTTPAborted, "example.com", "10.0.0.3", 0))
	r.Record(http(now, activity.HTTPRewritten, "api.example.com", "10.0.0.2", 3))
	r.Record(http(now.Add(-26*time.Hour), activity.HTTPAllowed, "api.example.com", "10.0.0.2", 0))
	r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.DNSForwarded})
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	hour := now.Unix() / 3600
	tests := []struct {
		name, key string
		want      int64
	}{
		{models.MetricBlocked, "", 2},
		{models.MetricAborted, "", 1},
		{models.MetricRewritten, "", 1},
		{models.MetricRemoved, "", 3},
		{models.MetricDNSQueries, "", 1},
		{models.MetricHostBlocked, "ads.example.com", 2},
		{models.MetricDeviceBlocked, "10.0.0.2", 2},
		{models.MetricDeviceRewritten, "10.0.0.2", 1},
		{models.MetricDeviceBlocked, "10.0.0.3", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name+" "+tt.key, func(t *testing.T) {
			if got := saved(t, conn, hour, tt.name, tt.key); got != tt.want {
				t.Errorf("saved %s %q = %d, want %d", tt.name, tt.key, got, tt.want)
			}
		})
	}

	if got := saved(t, conn, hour-26, models.MetricAllowed, ""); got != 1 {
		t.Errorf("saved allowed 26 hours earlier = %d, want 1", got)
	}
}

func TestFlushAddsToWhatWasSavedBeforeARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	conn := openDB(t, path)
	r := newRecorder(t, conn)
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	conn.Close()

	conn = openDB(t, path)
	again := newRecorder(t, conn)
	again.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	if err := again.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := saved(t, conn, now.Unix()/3600, models.MetricBlocked, ""); got != 2 {
		t.Errorf("saved blocked after a restart = %d, want both blocked requests added", got)
	}
}

func TestFlushKeepsCountsAfterAFailure(t *testing.T) {
	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	r := newRecorder(t, conn)
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.Flush(cancelled); err == nil {
		t.Fatal("Flush with a cancelled context succeeded, want an error")
	}

	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := saved(t, conn, now.Unix()/3600, models.MetricDeviceBlocked, "10.0.0.2"); got != 2 {
		t.Errorf("saved device blocked after a failed flush = %d, want both blocked requests kept", got)
	}
}

func TestPruneDropsOldHours(t *testing.T) {
	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	r := newRecorder(t, conn)
	r.now = func() time.Time { return now }
	old := now.Add(-40 * 24 * time.Hour)
	r.Record(http(old, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	if err := r.prune(t.Context()); err != nil {
		t.Fatal(err)
	}

	if got := saved(t, conn, old.Unix()/3600, models.MetricBlocked, ""); got != 0 {
		t.Errorf("saved blocked 40 days ago after pruning = %d, want 0", got)
	}

	if got := saved(t, conn, now.Unix()/3600, models.MetricBlocked, ""); got != 1 {
		t.Errorf("saved blocked now after pruning = %d, want 1", got)
	}
}
