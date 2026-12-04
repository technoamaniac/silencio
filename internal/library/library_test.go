package library

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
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
	book, err := New(ruleset.NewLoader(registry), nil, slog.New(slog.NewTextHandler(&logged, nil)), source.LocalRuleset{Path: first}, source.LocalRuleset{Path: second})
	if err != nil {
		t.Fatal(err)
	}

	if len(book.Rulesets()) != 2 || !book.IsIntercepted("ads.example.com") || !book.IsIntercepted("tracker.example.net") {
		t.Fatalf("after New: %d rulesets, hosts %v, want both directories loaded", len(book.Rulesets()), book.Hosts())
	}

	req, _ := http.NewRequest("GET", "https://ads.example.com/x", nil)
	if action, _ := book.ActionFor(t.Context(), req); action != rule.Abort {
		t.Errorf("ActionFor(blocked host) = %v, want Abort", action)
	}

	write(t, second, "b.txt", "||other.example.org^\n")
	if err := book.Reload(); err != nil {
		t.Fatal(err)
	}

	if book.IsIntercepted("tracker.example.net") || !book.IsIntercepted("other.example.org") {
		t.Errorf("after Reload hosts = %v, want the new ruleset's host only from the second directory", book.Hosts())
	}

	if line := logged.String(); !strings.Contains(line, "now intercepting new hosts") || !strings.Contains(line, "other.example.org") || strings.Contains(line, "hosts=[ads.example.com") {
		t.Errorf("log after Reload = %q, want a warning naming other.example.org, the only new host", line)
	}

	write(t, second, "b.txt", "||broken.example.org^$json-prune=[\n")
	if err := book.Reload(); err == nil {
		t.Fatal("Reload with an invalid ruleset succeeded, want error")
	}

	if !book.IsIntercepted("other.example.org") {
		t.Errorf("after a failed Reload hosts = %v, want the previous rulesets kept", book.Hosts())
	}
}

func TestLookupNamesTheListsThatCoverAHost(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "! Title: Alpha\n||shared.example.com^\n||only-a.example.com^\n")
	write(t, dir, "b.txt", "! Title: Beta\n||example.com^\n")

	book, err := New(ruleset.NewLoader(transform.NewRegistry()), nil, slog.New(slog.DiscardHandler), source.LocalRuleset{Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		host string
		want []Match
	}{
		{"only-a.example.com", []Match{{"Alpha", "only-a.example.com"}, {"Beta", "example.com"}}},
		{"deep.sub.shared.example.com", []Match{{"Alpha", "shared.example.com"}, {"Beta", "example.com"}}},
		{"example.com", []Match{{"Beta", "example.com"}}},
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

	book, err := New(ruleset.NewLoader(transform.NewRegistry()), nil, slog.New(slog.DiscardHandler), source.LocalRuleset{Path: dir})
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
