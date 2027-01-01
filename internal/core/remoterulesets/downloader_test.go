package remoterulesets

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/models"
)

// newDB returns a new database that is closed when the test ends.
func newDB(t *testing.T) *db.Client {
	t.Helper()

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	return conn
}

// newDownloader returns a Downloader of urls over database, saving into dir, that trusts server.
func newDownloader(t *testing.T, database *db.Client, dir string, server *httptest.Server, urls ...string) *Downloader {
	t.Helper()

	d, err := New(t.Context(), &Config{URLs: urls, Dir: dir, DB: database, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	return d
}

// stored returns the remote ruleset saved for raw.
func stored(t *testing.T, database *db.Client, raw string) *models.RemoteRuleset {
	t.Helper()

	list, err := database.RemoteRulesets.GetRemoteRulesets(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	for _, remote := range list {
		if remote.URL == raw {
			return remote
		}
	}

	t.Fatalf("no remote ruleset stored for %s", raw)

	return nil
}

func TestNewRejectsBadURLs(t *testing.T) {
	const list = "https://example.com/list.txt"
	var tooMany []string
	for i := range limits.RemoteRulesets + 1 {
		tooMany = append(tooMany, fmt.Sprintf("https://example.com/list%d.txt", i))
	}

	tests := []struct {
		name string
		urls []string
	}{
		{"plain http", []string{"http://example.com/list.txt"}},
		{"another scheme", []string{"ftp://example.com/x"}},
		{"no scheme", []string{"example.com/list.txt"}},
		{"no host", []string{"https://"}},
		{"listed twice", []string{list, list}},
		{"too many", tooMany},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(t.Context(), &Config{URLs: tt.urls, Dir: t.TempDir(), DB: newDB(t)}); err == nil {
				t.Errorf("New(%q) succeeded, want error", tt.urls)
			}
		})
	}
}

func TestRefreshDownloadsAndValidates(t *testing.T) {
	body, etag := "||ads.example.com^\n", `"v1"`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)

			return
		}

		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	dir, database, raw := t.TempDir(), newDB(t), server.URL+"/lists/ads.txt"
	d, err := New(t.Context(), &Config{URLs: []string{raw}, Dir: dir, DB: database, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	d.Refresh(t.Context())
	files, _ := filepath.Glob(filepath.Join(dir, "ads-*.txt"))
	if len(files) != 1 {
		t.Fatalf("after the first Refresh: files = %v, want one file", files)
	}

	if got := stored(t, database, raw); got.ETag != `"v1"` || got.Key+".txt" != filepath.Base(files[0]) {
		t.Errorf("stored after the first Refresh = %+v, want the server's ETag and the saved file's key", got)
	}

	d.Refresh(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) != body {
		t.Errorf("after Refresh with an unchanged list: file = %q, want %q", got, body)
	}

	etag, body = `"v2"`, "||ads.example.com^\n||more.example.com^\n"
	d.Refresh(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) != body {
		t.Errorf("after the list changed: file = %q, want the new body", got)
	}

	etag, body = `"v3"`, "<html>Not found</html>\n"
	d.Refresh(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) == body {
		t.Errorf("a download listing no sites replaced the working copy: file = %q", got)
	}
}

func TestRefreshKeepsCopyWhenServerFails(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	d := newDownloader(t, newDB(t), dir, server, server.URL+"/a.txt")

	d.Refresh(t.Context())
	status = http.StatusInternalServerError
	d.Refresh(t.Context())

	files, _ := filepath.Glob(filepath.Join(dir, "a-*.txt"))
	if len(files) != 1 {
		t.Errorf("after a server error files = %v, want the earlier copy kept", files)
	}
}

func TestRefreshRefusesOversizedLists(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0.0.0.0 ads.example.com\n", 10)))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	d := newDownloader(t, newDB(t), dir, server, server.URL+"/big.txt")
	d.maxBytes = 100
	d.Refresh(t.Context())

	if files, _ := filepath.Glob(filepath.Join(dir, "*.txt")); len(files) != 0 {
		t.Errorf("an oversized list was saved: %v", files)
	}
}

func TestRefreshRecordsEachCheck(t *testing.T) {
	status, body := http.StatusOK, "||ads.example.com^\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	dir, database, raw := t.TempDir(), newDB(t), server.URL+"/a.txt"
	d := newDownloader(t, database, dir, server, raw)
	clock := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return clock }

	if got := stored(t, database, raw); got.LastChecked != nil || got.Bytes != 0 {
		t.Fatalf("stored before any check = %+v, want an unchecked URL without a copy", got)
	}

	d.Refresh(t.Context())
	first := stored(t, database, raw)
	if first.LastChecked == nil || first.LastChanged == nil || first.Bytes != int64(len(body)) || first.Error != "" {
		t.Fatalf("stored after a good check = %+v, want it checked and changed, %d bytes and no error", first, len(body))
	}

	clock, status = clock.Add(time.Hour), http.StatusInternalServerError
	d.Refresh(t.Context())
	failed := stored(t, database, raw)
	if !strings.Contains(failed.Error, "500") || failed.Bytes != first.Bytes || !failed.LastChanged.Equal(*first.LastChanged) || !failed.LastChecked.Equal(clock) {
		t.Errorf("stored after a failed check = %+v, want the error, the new check time and the earlier copy's size and time", failed)
	}

	clock, status = clock.Add(time.Hour), http.StatusOK
	d.Refresh(t.Context())
	if got := stored(t, database, raw); got.Error != "" || !got.LastChanged.Equal(*first.LastChanged) {
		t.Errorf("stored after a later good check of the same list = %+v, want the error cleared and the copy unchanged since the first", got)
	}

	// A restart finds what was recorded, so the first check afterwards can ask the server whether anything changed.
	newDownloader(t, database, dir, server, raw)
	if got := stored(t, database, raw); got.Bytes != int64(len(body)) || got.LastChanged == nil || got.LastChecked == nil {
		t.Errorf("stored after a restart = %+v, want the saved copy's size and times", got)
	}
}

func TestKeys(t *testing.T) {
	first, second := "https://lists.example.com/b.txt", "https://lists.example.com/a.txt"
	d, err := New(t.Context(), &Config{URLs: []string{first, second}, Dir: t.TempDir(), DB: newDB(t)})
	if err != nil {
		t.Fatal(err)
	}

	if got, want := d.Keys(), []string{keyFor(first), keyFor(second)}; !slices.Equal(got, want) {
		t.Errorf("Keys() = %v, want %v, in the order the URLs are listed", got, want)
	}
}

func TestNewForgetsURLsNoLongerConfigured(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	dir, database := t.TempDir(), newDB(t)
	kept, dropped := "https://lists.example.com/kept.txt", "https://lists.example.com/dropped.txt"
	newDownloader(t, database, dir, server, kept, dropped)

	// The last is a download a crash cut short.
	files := []string{filepath.Join(dir, keyFor(kept)+".txt"), filepath.Join(dir, keyFor(dropped)+".txt"), filepath.Join(dir, "unknown-0123abcd.txt"), filepath.Join(dir, ".tmp-123")}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("||example.com^"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	newDownloader(t, database, dir, server, kept)

	for i, file := range files {
		_, err := os.Stat(file)
		if exists := err == nil; exists != (i == 0) {
			t.Errorf("%s exists = %v after restart, want %v", filepath.Base(file), exists, i == 0)
		}
	}

	if list, err := database.RemoteRulesets.GetRemoteRulesets(t.Context()); err != nil || len(list) != 1 || list[0].URL != kept {
		t.Errorf("stored after restart = %+v, %v, want only %s", list, err, kept)
	}
}

func TestNewForgetsACopyWhoseFileIsGone(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	database, raw := newDB(t), "https://lists.example.com/ads.txt"
	checked := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	remote := &models.RemoteRuleset{URL: raw, Key: keyFor(raw), ETag: `"v1"`, LastChecked: &checked, LastChanged: &checked, Bytes: 10}
	if _, err := database.RemoteRulesets.Update(t.Context(), []*models.RemoteRuleset{remote}); err != nil {
		t.Fatal(err)
	}

	newDownloader(t, database, t.TempDir(), server, raw)

	if got := stored(t, database, raw); got.ETag != "" || got.Bytes != 0 || got.LastChanged != nil || got.LastChecked == nil {
		t.Errorf("stored without its file = %+v, want no ETag, size or change time, and the check time kept", got)
	}
}
