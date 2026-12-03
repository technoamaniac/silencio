package rulebook

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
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

	book, err := New(ruleset.NewLoader(registry), slog.New(slog.DiscardHandler), Dir{first, ruleset.SourceFile}, Dir{second, ruleset.SourceFile})
	if err != nil {
		t.Fatal(err)
	}

	if len(book.Rulesets()) != 2 || !book.Contains("ads.example.com") || !book.Contains("tracker.example.net") {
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

	if book.Contains("tracker.example.net") || !book.Contains("other.example.org") {
		t.Errorf("after Reload hosts = %v, want the new ruleset's host only from the second directory", book.Hosts())
	}

	write(t, second, "b.txt", "||broken.example.org^$json-prune=[\n")
	if err := book.Reload(); err == nil {
		t.Fatal("Reload with an invalid ruleset succeeded, want error")
	}

	if !book.Contains("other.example.org") {
		t.Errorf("after a failed Reload hosts = %v, want the previous rulesets kept", book.Hosts())
	}
}

func TestSubscriptionsAreNamedWithoutTheirURL(t *testing.T) {
	files, subscriptions := t.TempDir(), t.TempDir()
	write(t, files, "home.txt", "||ads.example.com^\n")
	write(t, subscriptions, "secret-token-1a2b3c4d.txt", "||tracker.example.net^\n")
	write(t, subscriptions, "titled-5e6f7a8b.txt", "! Title: Shared list\n||other.example.org^\n")

	book, err := New(ruleset.NewLoader(nil), slog.New(slog.DiscardHandler), Dir{files, ruleset.SourceFile}, Dir{subscriptions, ruleset.SourceSubscription})
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, rs := range book.Rulesets() {
		got = append(got, rs.Name+" ("+rs.Source+")")
	}

	want := []string{"home (file)", "Subscription 1a2b3c4d (subscription)", "Shared list (subscription)"}
	if !slices.Equal(got, want) {
		t.Errorf("Rulesets() = %q, want %q", got, want)
	}
}

func TestLookupNamesTheListsThatCoverAHost(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "! Title: Alpha\n||shared.example.com^\n||only-a.example.com^\n")
	write(t, dir, "b.txt", "! Title: Beta\n||example.com^\n")

	book, err := New(ruleset.NewLoader(transform.NewRegistry()), slog.New(slog.DiscardHandler), Dir{Path: dir})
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
