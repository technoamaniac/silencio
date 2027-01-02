package library

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/transform"
	"github.com/technoamaniac/silencio/internal/transform/jsonbody"
)

func write(t *testing.T, dir, name, text string) {
	t.Helper()

	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReloadSwapsRulesetsAndKeepsOldOnError(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	write(t, first, "a.txt", "||ads.example.com^\n")
	write(t, second, "b.txt", "||tracker.example.net^\n")

	registry := transform.NewRegistry()
	jsonbody.Register(registry)

	var logged bytes.Buffer
	book, err := New(registry, nil, slog.New(slog.NewTextHandler(&logged, nil)), source.LocalRuleset{Path: first}, source.LocalRuleset{Path: second})
	if err != nil {
		t.Fatal(err)
	}

	if len(book.Rulesets()) != 2 || !book.IsIntercepted("ads.example.com") || !book.IsIntercepted("tracker.example.net") {
		t.Fatalf("after New: %d rulesets, hosts %v, want both directories loaded", len(book.Rulesets()), book.Hosts())
	}

	req, _ := http.NewRequest("GET", "https://ads.example.com/x", nil)
	if got := book.Decide(t.Context(), req).Action; got != rule.Abort {
		t.Errorf("Decide(blocked host) = %v, want Abort", got)
	}

	write(t, second, "b.txt", "||other.example.org^\n||search.example.org^$dnsrewrite=safe.example.org\n")
	if err := book.Reload(); err != nil {
		t.Fatal(err)
	}

	if book.IsIntercepted("tracker.example.net") || !book.IsIntercepted("other.example.org") || book.IsIntercepted("search.example.org") {
		t.Errorf("after Reload hosts = %v, want the new ruleset's blocked host only from the second directory", book.Hosts())
	}

	if got := book.RedirectsHost("search.example.org", netip.Addr{}); len(got) != 1 || got[0].DNSRewrite.Name != "safe.example.org" {
		t.Errorf("RedirectsHost(search.example.org) = %+v, want the new ruleset's redirect", got)
	}

	if log := logged.String(); !strings.Contains(log, `"now intercepting new hosts" count=1 hosts=[other.example.org]`) || !strings.Contains(log, `"now redirecting new hosts" count=1 hosts=[search.example.org]`) {
		t.Errorf("log after Reload = %q, want warnings naming other.example.org and search.example.org, the only new hosts", log)
	}

	write(t, second, "b.txt", "||broken.example.org^$json-prune=[\n")
	if err := book.Reload(); err == nil {
		t.Fatal("Reload with an invalid ruleset succeeded, want error")
	}

	if !book.IsIntercepted("other.example.org") {
		t.Errorf("after a failed Reload hosts = %v, want the previous rulesets kept", book.Hosts())
	}

	if status := book.Status(); status.Err == nil || status.LoadedAt.IsZero() {
		t.Errorf("Status() after a failed Reload = %+v, want its error and when the rulesets in use were loaded", status)
	}

	write(t, second, "b.txt", "||other.example.org^\n")
	if err := book.Reload(); err != nil {
		t.Fatal(err)
	}

	if status := book.Status(); status.Err != nil {
		t.Errorf("Status() after a fixed Reload = %+v, want no error", status)
	}
}

func TestReloadIfChanged(t *testing.T) {
	dir, remote := t.TempDir(), t.TempDir()
	write(t, dir, "a.txt", "||ads.example.com^\n")
	download := filepath.Join(remote, "list-1a2b3c4d.txt")
	write(t, remote, filepath.Base(download), "0.0.0.0 old.example.net\n")

	registry := transform.NewRegistry()
	jsonbody.Register(registry)
	book, err := New(registry, nil, slog.New(slog.DiscardHandler), source.LocalRuleset{Path: dir}, source.RemoteRuleset{Path: remote})
	if err != nil {
		t.Fatal(err)
	}

	// Each step changes the files, or not, then checks; a broken file is tried once, not on every check.
	for _, step := range []struct {
		name        string
		change      func()
		wantTried   bool
		wantErr     bool
		wantHost    string
		wantBlocked string // A host a downloaded list blocks, when set.
	}{
		{"unchanged", func() {}, false, false, "ads.example.com", "old.example.net"},
		{"download replaced", func() {
			if err := atomicfile.Write(download, []byte("0.0.0.0 new.example.net\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, true, false, "ads.example.com", "new.example.net"},
		{"edited", func() { write(t, dir, "a.txt", "||tracker.example.com^\n") }, true, false, "tracker.example.com", ""},
		{"file added", func() { write(t, dir, "b.txt", "||other.example.org^\n") }, true, false, "other.example.org", ""},
		{"broken", func() { write(t, dir, "b.txt", "||other.example.org^$json-prune=[\n") }, true, true, "other.example.org", ""},
		{"still broken", func() {}, false, false, "other.example.org", ""},
		{"file removed", func() { os.Remove(filepath.Join(dir, "b.txt")) }, true, false, "tracker.example.com", ""},
		{"unreadable", func() { os.Mkdir(filepath.Join(dir, "c.txt"), 0o755) }, true, true, "tracker.example.com", ""},
		{"still unreadable", func() {}, false, false, "tracker.example.com", ""},
	} {
		step.change()
		tried, err := book.ReloadIfChanged()
		if tried != step.wantTried || (err != nil) != step.wantErr {
			t.Errorf("%s: ReloadIfChanged() = %v, %v, want %v and an error %v", step.name, tried, err, step.wantTried, step.wantErr)
		}

		if !book.IsIntercepted(step.wantHost) {
			t.Errorf("%s: hosts = %v, want %s", step.name, book.Hosts(), step.wantHost)
		}

		if _, ok := book.BlocksHost(step.wantBlocked, netip.Addr{}); step.wantBlocked != "" && !ok {
			t.Errorf("%s: BlocksHost(%s) = false, want true", step.name, step.wantBlocked)
		}
	}
}

func TestLookupNamesTheListsThatCoverAHost(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "! Title: Alpha\n||shared.example.com^\n||only-a.example.com^\n")
	write(t, dir, "b.txt", "! Title: Beta\n||example.com^\n")
	remote := t.TempDir()
	write(t, remote, "hosts-1a2b3c4d.txt", "# Title: Hosts\n0.0.0.0 ads.example.net\n||tracker.example.org^\n||only-a.example.com^\n")

	book, err := New(transform.NewRegistry(), nil, slog.New(slog.DiscardHandler), source.LocalRuleset{Path: dir}, source.RemoteRuleset{Path: remote})
	if err != nil {
		t.Fatal(err)
	}

	if book.IsIntercepted("ads.example.net") || book.IsIntercepted("tracker.example.org") || book.HostCount() != 4 {
		t.Errorf("after New: hosts %v, %d counted, want the host list's hosts not intercepted and counted with example.com", book.Hosts(), book.HostCount())
	}

	if r, ok := book.BlocksHost("a.tracker.example.org", netip.Addr{}); !ok || r.Ruleset != "Hosts" || r.Text != "||tracker.example.org^" {
		t.Errorf("BlocksHost(a.tracker.example.org) = %+v, %v, want the host list's entry", r, ok)
	}

	for _, tt := range []struct {
		host string
		want []Match
	}{
		{"only-a.example.com", []Match{{"Alpha", "only-a.example.com"}, {"Beta", "example.com"}}},
		{"deep.sub.shared.example.com", []Match{{"Alpha", "shared.example.com"}, {"Beta", "example.com"}}},
		{"example.com", []Match{{"Beta", "example.com"}}},
		{"ads.example.net", nil},
		{"example.net", nil},
	} {
		t.Run(tt.host, func(t *testing.T) {
			if got := book.Lookup(tt.host); !slices.Equal(got, tt.want) {
				t.Errorf("Lookup(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

func TestWasIntercepted(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "||old.example.com^\n")

	book, err := New(transform.NewRegistry(), nil, slog.New(slog.DiscardHandler), source.LocalRuleset{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	clock := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	book.now = func() time.Time { return clock }

	if book.WasIntercepted("old.example.com") {
		t.Error("WasIntercepted(old.example.com) before any reload = true, want false")
	}

	write(t, dir, "a.txt", "||new.example.com^\n")
	if err := book.Reload(); err != nil {
		t.Fatal(err)
	}

	for host, want := range map[string]bool{"old.example.com": true, "cdn.old.example.com": true, "new.example.com": false, "never.example.com": false} {
		if got := book.WasIntercepted(host); got != want {
			t.Errorf("WasIntercepted(%s) just after a reload = %v, want %v", host, got, want)
		}
	}

	clock = clock.Add(retiredFor)
	if book.WasIntercepted("old.example.com") {
		t.Error("WasIntercepted(old.example.com) an hour after the reload = true, want false")
	}
}
