package controllers

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/services"
	"github.com/technoamaniac/silencio/internal/services/metrics"
)

// fakeMetrics answers every range with the same three blocked requests, and says three were blocked for the phone today.
type fakeMetrics struct{}

func (fakeMetrics) GetDeviceActivity(context.Context, *metrics.DeviceActivityInput) ([]*metrics.DeviceActivity, error) {
	return []*metrics.DeviceActivity{{IP: phone, Blocked: 3}}, nil
}

func (fakeMetrics) GetSnapshot(_ context.Context, input *metrics.SnapshotInput) (*metrics.Snapshot, error) {
	if input.Range != metrics.Range24h && input.Range != metrics.Range7d && input.Range != metrics.Range30d {
		return nil, metrics.ErrRange
	}

	return &metrics.Snapshot{
		Range:      input.Range,
		Buckets:    []*metrics.Bucket{{Start: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), Counts: metrics.Counts{Blocked: 3, Removed: 7}}},
		Totals:     metrics.Counts{Blocked: 3, Removed: 7},
		TopHosts:   []*metrics.TopHost{{Host: "ads.example.com", Count: 3}},
		TopDevices: []*metrics.TopDevice{{IP: phone.String(), Name: "Phone", Blocked: 3}},
		TopRules:   []*metrics.TopRule{{Ruleset: "Example", Rule: "||ads.example.com^", Count: 3}},
	}, nil
}

func TestMetricsGet(t *testing.T) {
	mux := http.NewServeMux()
	NewMetrics(&services.Catalog{Metrics: fakeMetrics{}, Rulesets: newFakeRulesets(t)}, slog.New(slog.DiscardHandler)).Register(mux)

	type response struct {
		Range   string
		Buckets []struct {
			Start   time.Time
			Blocked int64
		}
		Totals          struct{ Blocked, Removed int64 }
		Loaded          struct{ Rules, Hosts, Rulesets int }
		TopBlockedHosts []struct{ Host string }
		TopDevices      []struct{ IP string }
		TopRules        []struct{ Ruleset, Rule string }
	}

	get := func(query string) *http.Response {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/metrics"+query, nil))

		return w.Result()
	}

	day := decode[response](t, get("?range=24h"))
	if day.Range != "24h" || day.Totals.Blocked != 3 || len(day.Buckets) != 1 || day.Buckets[0].Blocked != 3 || day.Loaded.Rules != 1 || day.Loaded.Hosts != 2 || day.Loaded.Rulesets != 1 {
		t.Errorf("metrics = %+v", day)
	}

	week := decode[response](t, get(""))
	if week.Range != "7d" || len(week.TopBlockedHosts) != 1 || len(week.TopDevices) != 1 || len(week.TopRules) != 1 || week.TopRules[0].Ruleset != "Example" || week.TopRules[0].Rule != "||ads.example.com^" {
		t.Errorf("metrics = %+v, want the 7d default with tops", week)
	}

	if resp := get("?range=1y"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET /api/metrics?range=1y = %d, want 400", resp.StatusCode)
	}

	if resp := get("?tz=Not/AZone"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("GET /api/metrics?tz=Not/AZone = %d, want 400", resp.StatusCode)
	}

	if resp := get("?tz=UTC"); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/metrics?tz=UTC = %d, want 200", resp.StatusCode)
	}
}
