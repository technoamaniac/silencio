package metrics

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/core/recorder"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

var now = time.Date(2026, 12, 2, 10, 30, 0, 0, time.UTC)

// newService returns a Service and the Recorder it reads from, on one new database.
func newService(t *testing.T) (*service, *recorder.Recorder) {
	t.Helper()

	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	r := recorder.New(conn, slog.New(slog.DiscardHandler))
	svc := New(conn, r).(*service)
	svc.location = time.UTC
	svc.now = func() time.Time { return now }
	if _, err := conn.Devices.Update(t.Context(), []*models.Device{{IP: netip.MustParseAddr("10.0.0.2"), Hostname: "Phone", LastSeen: &now}}); err != nil {
		t.Fatal(err)
	}

	return svc, r
}

func openDB(t *testing.T, path string) *db.Client {
	t.Helper()
	conn, err := db.New(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	return conn
}

// adminContext carries the admin as the caller.
func adminContext(t *testing.T) context.Context {
	t.Helper()

	return auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
}

func http(at time.Time, action activity.Action, host, ip string, removed int) activity.Event {
	return activity.Event{Time: at, Kind: activity.KindHTTP, Action: action, Host: host, Removed: removed, Client: activity.Client{IP: netip.MustParseAddr(ip), Name: "Phone"}}
}

func TestGetSnapshotCountsByRange(t *testing.T) {
	svc, r := newService(t)
	blocked := http(now, activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0)
	blocked.Rule, blocked.Ruleset = "||ads.example.com^$redirect=nooptext", "Ads"
	r.Record(blocked)
	r.Record(blocked)
	r.Record(http(now, activity.HTTPAborted, "example.com", "10.0.0.3", 0))
	rewritten := http(now.Add(-2*time.Hour), activity.HTTPRewritten, "api.example.com", "10.0.0.2", 3)
	rewritten.RewriteRules = []activity.RewriteRule{{Rule: "||api.example.com/feed^$feed", Ruleset: "Feeds", Removed: 3}}
	r.Record(rewritten)
	r.Record(http(now.Add(-26*time.Hour), activity.HTTPAllowed, "api.example.com", "10.0.0.2", 0))
	r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.DNSForwarded, Host: "example.net"})
	r.Record(activity.Event{Time: now, Kind: activity.KindDNS, Action: activity.DNSDenied, QType: "A", Host: "denied.example.com"})

	if _, err := svc.GetSnapshot(t.Context(), &SnapshotInput{Range: Range24h}); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetSnapshot without a caller = %v, want an unauthorized error", err)
	}

	day, err := svc.GetSnapshot(adminContext(t), &SnapshotInput{Range: Range24h})
	if err != nil {
		t.Fatal(err)
	}

	if len(day.Buckets) != 24 || day.Totals.Blocked != 2 || day.Totals.Aborted != 1 || day.Totals.Rewritten != 1 || day.Totals.Removed != 3 || day.Totals.DNSQueries != 2 || day.Totals.DNSDenied != 1 || day.Totals.Allowed != 0 {
		t.Errorf("24h = %d buckets, totals %+v", len(day.Buckets), day.Totals)
	}

	if last := day.Buckets[23]; last.Blocked != 2 || !last.Start.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("last hourly bucket = %+v, want 2 blocked starting 10:00", last)
	}

	week, _ := svc.GetSnapshot(adminContext(t), &SnapshotInput{Range: Range7d})
	if len(week.Buckets) != 7 || week.Totals.Allowed != 1 || week.Totals.Blocked != 2 || week.Buckets[6].Blocked != 2 || week.Buckets[5].Allowed != 1 {
		t.Errorf("7d = %d buckets, totals %+v, last two %+v", len(week.Buckets), week.Totals, week.Buckets[5:])
	}

	if len(week.TopHosts) != 3 || *week.TopHosts[0] != (TopHost{Host: "ads.example.com", Count: 2}) {
		t.Errorf("top hosts = %+v, want ads.example.com first with 2, and the denied lookup's host among them", week.TopHosts)
	}

	if len(week.TopDevices) != 2 || week.TopDevices[0].IP != "10.0.0.2" || week.TopDevices[0].Blocked != 2 || week.TopDevices[0].Name != "Phone" {
		t.Errorf("top devices = %+v", week.TopDevices)
	}

	if len(week.TopRules) != 2 || *week.TopRules[0] != (TopRule{Ruleset: "Ads", Rule: "||ads.example.com^$redirect=nooptext", Count: 2}) || *week.TopRules[1] != (TopRule{Ruleset: "Feeds", Rule: "||api.example.com/feed^$feed", Count: 1}) {
		t.Errorf("top rules = %+v, want the blocking rule with 2, then the rewrite rule with 1", week.TopRules)
	}

	if _, err := svc.GetSnapshot(adminContext(t), &SnapshotInput{Range: "1y"}); err == nil {
		t.Error("GetSnapshot(1y) succeeded, want an error")
	}

	// A caller's own zone moves the day boundary: 22:30 UTC the day before is already today at UTC+9.
	zoned, zonedRecorder := newService(t)
	zonedRecorder.Record(http(now.Add(-12*time.Hour), activity.HTTPBlocked, "ads.example.com", "10.0.0.2", 0))
	east, err := zoned.GetSnapshot(adminContext(t), &SnapshotInput{Range: Range7d, Location: time.FixedZone("UTC+9", 9*3600)})
	if err != nil {
		t.Fatal(err)
	}

	if last := east.Buckets[6]; last.Blocked != 1 || !last.Start.Equal(time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)) {
		t.Errorf("7d at UTC+9, last bucket = %+v, want 1 blocked starting 15:00 UTC the day before", last)
	}
}

func TestGetDeviceActivity(t *testing.T) {
	svc, r := newService(t)
	phone, tv := "10.0.0.2", "10.0.0.3"
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", phone, 0))
	r.Record(http(now, activity.HTTPRewritten, "api.example.com", phone, 2))
	r.Record(http(now, activity.HTTPBlocked, "ads.example.com", tv, 0))
	r.Record(http(now.Add(-48*time.Hour), activity.HTTPBlocked, "ads.example.com", "10.0.0.4", 0)) // Not today.

	if _, err := svc.GetDeviceActivity(t.Context(), &DeviceActivityInput{}); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetDeviceActivity without a caller = %v, want an unauthorized error", err)
	}

	got, err := svc.GetDeviceActivity(adminContext(t), &DeviceActivityInput{})
	if err != nil || len(got) != 2 {
		t.Fatalf("GetDeviceActivity() = %+v, %v, want the two devices there was activity for today", got, err)
	}

	want := []*DeviceActivity{
		{IP: netip.MustParseAddr(phone), Blocked: 1, Rewritten: 1},
		{IP: netip.MustParseAddr(tv), Blocked: 1},
	}
	for i := range want {
		if *got[i] != *want[i] {
			t.Errorf("GetDeviceActivity()[%d] = %+v, want %+v", i, *got[i], *want[i])
		}
	}

	// Today begins at the caller's midnight, so 22:30 UTC the day before is already today at UTC+9.
	r.Record(http(now.Add(-12*time.Hour), activity.HTTPBlocked, "ads.example.com", "10.0.0.5", 0))
	east, err := svc.GetDeviceActivity(adminContext(t), &DeviceActivityInput{Location: time.FixedZone("UTC+9", 9*3600)})
	if err != nil || len(east) != 3 {
		t.Errorf("GetDeviceActivity() at UTC+9 = %+v, %v, want the extra device that was active after local midnight", east, err)
	}
}
