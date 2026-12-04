package remoterulesets

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/transform"
)

// testEdit is a body-editing modifier that does nothing, so a rule using it must have a host anchor.
type testEdit struct{}

func (testEdit) Apply(context.Context, *http.Request, []byte) (rule.Result, error) {
	return rule.Result{}, nil
}

// testLoader returns a Loader that knows the test-edit modifier.
func testLoader() *ruleset.Loader {
	reg := transform.NewRegistry()
	reg.Register("test-edit", func(value string) (rule.Transform, error) {
		if value == "" {
			return nil, errors.New("value required")
		}

		return testEdit{}, nil
	})

	return ruleset.NewLoader(reg)
}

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

	d, err := New(t.Context(), &Config{URLs: urls, Dir: dir, Interval: time.Hour, Loader: testLoader(), DB: database, Client: server.Client()})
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
	tests := []struct {
		name          string
		urls, trusted []string
	}{
		{"plain http", []string{"http://example.com/list.txt"}, nil},
		{"another scheme", []string{"ftp://example.com/x"}, nil},
		{"no scheme", []string{"example.com/list.txt"}, nil},
		{"no host", []string{"https://"}, nil},
		{"trusted plain http", nil, []string{"http://example.com/list.txt"}},
		{"listed twice", []string{list, list}, nil},
		{"listed as trusted too", []string{list}, []string{list}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(t.Context(), &Config{URLs: tt.urls, TrustedURLs: tt.trusted, Dir: t.TempDir(), DB: newDB(t)}); err == nil {
				t.Errorf("New(%q, trusted %q) succeeded, want error", tt.urls, tt.trusted)
			}
		})
	}
}

func TestIsTrusted(t *testing.T) {
	const plain, trusted = "https://example.com/plain.txt", "https://example.com/trusted.txt"
	d, err := New(t.Context(), &Config{URLs: []string{plain}, TrustedURLs: []string{trusted}, Dir: t.TempDir(), DB: newDB(t)})
	if err != nil {
		t.Fatal(err)
	}

	if d.IsTrusted(keyFor(plain)) || !d.IsTrusted(keyFor(trusted)) {
		t.Errorf("IsTrusted(plain, trusted) = %v, %v, want false, true", d.IsTrusted(keyFor(plain)), d.IsTrusted(keyFor(trusted)))
	}
}

func TestRefreshDownloadsValidatesAndReportsChanges(t *testing.T) {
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

	dir, database, raw, changes := t.TempDir(), newDB(t), server.URL+"/lists/ads.txt", 0
	d, err := New(t.Context(), &Config{
		URLs: []string{raw}, Dir: dir, Interval: time.Hour, Loader: testLoader(), DB: database, Client: server.Client(),
		OnChange: func() { changes++ },
	})
	if err != nil {
		t.Fatal(err)
	}

	d.Refresh(t.Context())
	files, _ := filepath.Glob(filepath.Join(dir, "ads-*.txt"))
	if len(files) != 1 || changes != 1 {
		t.Fatalf("after the first Refresh: files = %v, changes = %d, want one file and one change", files, changes)
	}

	if got := stored(t, database, raw); got.ETag != `"v1"` || got.Key+".txt" != filepath.Base(files[0]) {
		t.Errorf("stored after the first Refresh = %+v, want the server's ETag and the saved file's key", got)
	}

	d.Refresh(t.Context())
	if changes != 1 {
		t.Errorf("Refresh with an unchanged list reported %d changes, want still 1", changes)
	}

	etag, body = `"v2"`, "||ads.example.com^\n||more.example.com^\n"
	d.Refresh(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) != body || changes != 2 {
		t.Errorf("after the list changed: file = %q, changes = %d, want the new body and 2 changes", got, changes)
	}

	etag, body = `"v3"`, "/ads$test-edit=x"
	d.Refresh(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) == "/ads$test-edit=x" || changes != 2 {
		t.Errorf("an invalid list replaced the working copy: file = %q, changes = %d", got, changes)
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
		_, _ = w.Write([]byte(strings.Repeat("a\n", maxBytes)))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	newDownloader(t, newDB(t), dir, server, server.URL+"/big.txt").Refresh(t.Context())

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
	if got := stored(t, database, raw); got.Error != "" {
		t.Errorf("stored after a later good check has error %q, want it cleared", got.Error)
	}

	// A restart finds what was recorded, so the first check afterwards can ask the server whether anything changed.
	newDownloader(t, database, dir, server, raw)
	if got := stored(t, database, raw); got.Bytes != int64(len(body)) || got.LastChanged == nil || got.LastChecked == nil {
		t.Errorf("stored after a restart = %+v, want the saved copy's size and times", got)
	}
}

func TestRefreshSkipsWhileAnotherRuns(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	t.Cleanup(server.Close)

	d := newDownloader(t, newDB(t), t.TempDir(), server, server.URL+"/a.txt")

	done := make(chan bool)
	go func() { done <- d.Refresh(t.Context()) }()

	<-entered
	if d.Refresh(t.Context()) {
		t.Error("Refresh during another Refresh = true, want false")
	}

	close(release)
	if !<-done {
		t.Error("the first Refresh = false, want true")
	}
}

func TestNewForgetsURLsNoLongerConfigured(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	dir, database := t.TempDir(), newDB(t)
	kept, dropped := "https://lists.example.com/kept.txt", "https://lists.example.com/dropped.txt"
	newDownloader(t, database, dir, server, kept, dropped)

	files := []string{filepath.Join(dir, keyFor(kept)+".txt"), filepath.Join(dir, keyFor(dropped)+".txt"), filepath.Join(dir, "unknown-0123abcd.txt")}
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
