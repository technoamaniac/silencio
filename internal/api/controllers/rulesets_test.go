package controllers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/services/rulesets"
)

// fakeRulesets has one remote ruleset with one rule and a skipped line, intercepts example.com, reports one good and one failing URL, and counts the refreshes asked for; busy makes a refresh find one already running, staleErr makes reading stale rules fail.
type fakeRulesets struct {
	loaded    *ruleset.Ruleset
	refreshes int
	busy      bool
	staleErr  error
	loadErr   error
}

func newFakeRulesets(t *testing.T) *fakeRulesets {
	t.Helper()

	rs, err := ruleset.NewLoader(nil).Load("Example", strings.NewReader("||example.com/ads^\nexample.com##.ad\n"))
	if err != nil {
		t.Fatal(err)
	}

	rs.Source, rs.Key = source.RemoteName, "example"

	return &fakeRulesets{loaded: rs}
}

func (f *fakeRulesets) GetLoaded(context.Context) (*rulesets.Loaded, error) {
	return &rulesets.Loaded{Rulesets: []*ruleset.Ruleset{f.loaded}, Rules: 1, Hosts: 2}, nil
}

// GetStaleRules reports a rewrite rule in the ruleset that ran often without removing anything.
func (f *fakeRulesets) GetStaleRules(context.Context) ([]*rulesets.StaleRule, error) {
	if f.staleErr != nil {
		return nil, f.staleErr
	}

	return []*rulesets.StaleRule{{RulesetKey: f.loaded.Key, Rule: rule.Rule{Ruleset: "Example", Line: 3, Text: "||example.com/feed^$json-prune=keys=ads", Action: rule.Rewrite}, Runs: 40}}, nil
}

func (*fakeRulesets) CheckHost(_ context.Context, host string) (*rulesets.Check, error) {
	switch host {
	case "example.com":
		return &rulesets.Check{Host: host, Matches: []library.Match{{List: "Example", Entry: "example.com"}}}, nil
	case "example.net":
		return &rulesets.Check{Host: host}, nil
	}

	return nil, fault.Errorf(fault.Invalid, "%q is not a domain", host)
}

func (*fakeRulesets) GetRemoteRulesets(context.Context) ([]*models.RemoteRuleset, error) {
	checked := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	changed := checked.Add(-time.Hour)

	return []*models.RemoteRuleset{
		{URL: "https://lists.example.com/ads.txt?token=secret", Key: "ads-list", LastChecked: &checked, LastChanged: &changed, Bytes: 2048},
		{URL: "https://example.org/broken.txt", Key: "broken-list", LastChecked: &checked, Error: "server answered 404 Not Found"},
	}, nil
}

func (f *fakeRulesets) GetReloadStatus(context.Context) (*library.Status, error) {
	return &library.Status{LoadedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC), Err: f.loadErr}, nil
}

func (f *fakeRulesets) RefreshRulesets(context.Context) (bool, error) {
	if f.busy {
		return false, nil
	}

	f.refreshes++

	return true, nil
}

// serveRulesets returns a mux with the controller's endpoints, open to everyone.
func serveRulesets(f *fakeRulesets) *http.ServeMux {
	mux := http.NewServeMux()
	NewRulesets(f, slog.New(slog.DiscardHandler)).Register(mux)

	return mux
}

func TestRulesetsList(t *testing.T) {
	tests := []struct {
		name      string
		staleErr  error
		wantStale int
	}{
		{"with stale rules", nil, 1},
		{"stale rules unreadable", errors.New("database is locked"), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeRulesets(t)
			f.staleErr = tt.staleErr

			w := httptest.NewRecorder()
			serveRulesets(f).ServeHTTP(w, httptest.NewRequest("GET", "/api/rulesets", nil))

			if w.Code != http.StatusOK {
				t.Fatalf("GET /api/rulesets = %d, want %d", w.Code, http.StatusOK)
			}

			list := decode[[]struct {
				Name    string
				Source  string
				Rules   int
				Hosts   int
				Skipped []struct {
					Line   int
					Reason string
				}
				Stale []struct {
					Line int
					Text string
					Runs int64
				}
			}](t, w.Result())
			if len(list) != 1 || list[0].Name != "Example" || list[0].Source != "remote" || list[0].Rules != 1 || list[0].Hosts != 1 || len(list[0].Skipped) != 1 || list[0].Skipped[0].Line != 2 {
				t.Fatalf("rulesets = %+v, want Example from a remote ruleset with one rule on example.com and line 2 skipped", list)
			}

			if len(list[0].Stale) != tt.wantStale {
				t.Fatalf("stale rules = %+v, want %d", list[0].Stale, tt.wantStale)
			}

			if tt.wantStale > 0 && (list[0].Stale[0].Line != 3 || list[0].Stale[0].Runs != 40 || list[0].Stale[0].Text != "||example.com/feed^$json-prune=keys=ads") {
				t.Errorf("stale rules = %+v, want line 3, which ran 40 times", list[0].Stale)
			}
		})
	}
}

func TestRulesetsCheck(t *testing.T) {
	type result struct {
		Host        string
		Intercepted bool
		Matches     []struct{ List, Entry string }
	}

	tests := []struct {
		query  string
		status int
		want   result
	}{
		{"example.com", http.StatusOK, result{Host: "example.com", Intercepted: true, Matches: []struct{ List, Entry string }{{"Example", "example.com"}}}},
		{"example.net", http.StatusOK, result{Host: "example.net"}},
		{"nonsense", http.StatusBadRequest, result{}},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			w := httptest.NewRecorder()
			serveRulesets(newFakeRulesets(t)).ServeHTTP(w, httptest.NewRequest("GET", "/api/check?host="+tt.query, nil))

			if w.Code != tt.status {
				t.Fatalf("GET /api/check?host=%s = %d, want %d", tt.query, w.Code, tt.status)
			}

			if tt.status != http.StatusOK {
				return
			}

			got := decode[result](t, w.Result())
			if got.Host != tt.want.Host || got.Intercepted != tt.want.Intercepted || len(got.Matches) != len(tt.want.Matches) {
				t.Errorf("GET /api/check?host=%s = %+v, want %+v", tt.query, got, tt.want)
			}
		})
	}
}

func TestRulesetsListRemote(t *testing.T) {
	w := httptest.NewRecorder()
	serveRulesets(newFakeRulesets(t)).ServeHTTP(w, httptest.NewRequest("GET", "/api/remote-rulesets", nil))

	list := decode[[]struct {
		URL         string
		LastChecked *time.Time
		LastChanged *time.Time
		Bytes       int64
		Error       string
	}](t, w.Result())
	if len(list) != 2 || list[0].Bytes != 2048 || list[0].LastChanged == nil || list[0].Error != "" || list[1].Error == "" || list[1].LastChanged != nil {
		t.Errorf("remote rulesets = %+v, want a good one with its size and a failing one with its error and no copy", list)
	}
}

func TestRulesetsRefresh(t *testing.T) {
	f := newFakeRulesets(t)
	mux := serveRulesets(f)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/rulesets/refresh", nil))

	if w.Code != http.StatusNoContent || f.refreshes != 1 {
		t.Errorf("POST /api/rulesets/refresh = %d after %d refreshes, want 204 and one", w.Code, f.refreshes)
	}

	f.busy = true
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/rulesets/refresh", nil))

	if w.Code != http.StatusAccepted || f.refreshes != 1 {
		t.Errorf("POST /api/rulesets/refresh while one runs = %d after %d refreshes, want 202 and no new one", w.Code, f.refreshes)
	}
}

func TestRulesetsStatus(t *testing.T) {
	for _, tt := range []struct {
		name     string
		loadErr  error
		wantBody string
	}{
		{"loaded", nil, `{"loadedAt":"2026-12-02T09:00:00Z"}`},
		{"broken ruleset", errors.New("line 3: broken"), `{"loadedAt":"2026-12-02T09:00:00Z","error":"line 3: broken"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeRulesets(t)
			f.loadErr = tt.loadErr
			w := httptest.NewRecorder()
			serveRulesets(f).ServeHTTP(w, httptest.NewRequest("GET", "/api/rulesets/status", nil))

			if body := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || body != tt.wantBody {
				t.Errorf("GET /api/rulesets/status = %d %s, want 200 %s", w.Code, body, tt.wantBody)
			}
		})
	}
}
