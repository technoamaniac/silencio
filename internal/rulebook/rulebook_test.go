package rulebook

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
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

	book, err := New(ruleset.NewLoader(registry), slog.New(slog.DiscardHandler), first, second)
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
