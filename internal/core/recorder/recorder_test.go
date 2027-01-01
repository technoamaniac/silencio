package recorder

import (
	"context"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/limits"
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
	r.now = func() time.Time { return now }
	blocked := http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0)
	blocked.Rule, blocked.Ruleset = "||ads.example.com^", "Ads"
	r.Record(blocked)
	r.Record(blocked)
	r.Record(http(now, activity.HTTPAborted, "example.com", "10.0.0.3", 0))
	rewritten := http(now, activity.HTTPRewritten, "api.example.com", "10.0.0.2", 3)
	rewritten.RewriteRules = []activity.RewriteRule{{Rule: "||api.example.com/feed^$feed", Ruleset: "Feeds", Removed: 3}, {Rule: "||api.example.com/feed^$stale", Ruleset: "Feeds"}}
	r.Record(rewritten)
	allowed := http(now.Add(-26*time.Hour), activity.HTTPAllowed, "api.example.com", "10.0.0.2", 0)
	allowed.RewriteRules = []activity.RewriteRule{{Rule: "||api.example.com/feed^$stale", Ruleset: "Feeds"}}
	r.Record(allowed)
	broken := http(now, activity.HTTPAllowed, "api.example.com", "10.0.0.2", 0)
	broken.RewriteRules = []activity.RewriteRule{{Rule: "||api.example.com/feed^$feed", Ruleset: "Feeds"}, {Rule: "||api.example.com/feed^$broken", Ruleset: "Feeds", Failed: true}}
	r.Record(broken)
	r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.DNSForwarded})
	for _, qtype := range []string{"A", "AAAA", "HTTPS"} {
		r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.DNSDenied, QType: qtype, Host: "denied.example.com", Client: activity.Client{IP: netip.MustParseAddr("10.0.0.3")}, Rule: "||denied.example.com^", Ruleset: "Ads"})
	}
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Then more new hosts, devices and rules than the hour has room for, while those it stores keep counting.
	flood := limits.KeysPerHour + 1
	for i := range flood {
		byRule := http(now, activity.HTTPBlocked, fmt.Sprintf("n%d.example.net", i), "10.0.0.2", 0)
		byRule.Rule, byRule.Ruleset = fmt.Sprintf("||n%d.example.net^", i), "Flood"
		r.Record(byRule)
		r.Record(http(now, activity.HTTPBlocked, "ads.example.com", netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String(), 0))
	}

	// A rewrite rule first run after them still counts, as rules that decide never crowd out rules that rewrite.
	late := http(now, activity.HTTPAllowed, "api.example.com", "10.0.0.2", 0)
	late.RewriteRules = []activity.RewriteRule{{Rule: "||api.example.com/feed^$late", Ruleset: "Feeds"}}
	r.Record(late)

	hour := now.Unix() / 3600
	if got := len(r.stripes[maphash.Comparable(r.seed, netip.MustParseAddr("10.0.0.2"))%stripes].pending[hour].hosts); got != limits.KeysPerHour {
		t.Errorf("hosts held for one device's hour = %d, want %d", got, limits.KeysPerHour)
	}

	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	// The rule hits are the rules that decide, then four that rewrite.
	for name, want := range map[string]int{models.MetricHostBlocked: limits.KeysPerHour, models.MetricDeviceBlocked: limits.KeysPerHour, models.MetricRuleHits: limits.KeysPerHour + 4} {
		rows, err := conn.Metrics.GetMetrics(t.Context(), &db.GetMetricsInput{First: hour, Last: hour, Names: []string{name}})
		if err != nil || len(rows) != want {
			t.Errorf("saved %s rows for the hour = %d (%v), want %d", name, len(rows), err, want)
		}
	}

	tests := []struct {
		name, key string
		want      int64
	}{
		{models.MetricBlocked, "", int64(2 + 2*flood)},
		{models.MetricAborted, "", 1},
		{models.MetricRewritten, "", 1},
		{models.MetricRemoved, "", 3},
		{models.MetricDNSQueries, "", 4},
		{models.MetricDNSDenied, "", 1},
		{models.MetricHostBlocked, "denied.example.com", 1},
		{models.MetricHostBlocked, "ads.example.com", int64(2 + flood)},
		{models.MetricDeviceBlocked, "10.0.0.2", int64(2 + flood)},
		{models.MetricDeviceRewritten, "10.0.0.2", 1},
		{models.MetricDeviceBlocked, "10.0.0.3", 2},
		{models.MetricRuleHits, models.RuleKey("Ads", "||denied.example.com^"), 1},
		{models.MetricRuleHits, models.RuleKey("Ads", "||ads.example.com^"), 2},
		{models.MetricRuleHits, models.RuleKey("Feeds", "||api.example.com/feed^$feed"), 1},
		{models.MetricRuleRemoved, models.RuleKey("Feeds", "||api.example.com/feed^$feed"), 3},
		{models.MetricRuleHits, models.RuleKey("Feeds", "||api.example.com/feed^$stale"), 1},
		{models.MetricRuleRemoved, models.RuleKey("Feeds", "||api.example.com/feed^$stale"), 0},
		{models.MetricRuleHits, models.RuleKey("Feeds", "||api.example.com/feed^$broken"), 1},
		{models.MetricRuleHits, models.RuleKey("Feeds", "||api.example.com/feed^$late"), 1},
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

	if got := saved(t, conn, hour-26, models.MetricRuleHits, models.RuleKey("Feeds", "||api.example.com/feed^$stale")); got != 1 {
		t.Errorf("saved rule hits 26 hours earlier = %d, want 1 for the rewrite rule that ran on an allowed response", got)
	}

	later := now.Add(2 * time.Hour)
	r.now = func() time.Time { return later }
	r.Record(http(later, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	if err := r.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, found := r.kept[later.Unix()/3600]; !found || len(r.kept) != 1 {
		t.Errorf("hours whose hosts and devices are remembered two hours later = %d, want only the current one", len(r.kept))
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
