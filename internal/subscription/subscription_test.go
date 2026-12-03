package subscription

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewRejectsPlainHTTP(t *testing.T) {
	for _, raw := range []string{"http://example.com/list.txt", "ftp://example.com/x", "example.com/list.txt", "https://"} {
		if _, err := New(Config{URLs: []string{raw}, Dir: t.TempDir()}); err == nil {
			t.Errorf("New(%q) succeeded, want error", raw)
		}
	}
}

func TestUpdateDownloadsValidatesAndReportsChanges(t *testing.T) {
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

	dir, changes := t.TempDir(), 0
	sub, err := New(Config{
		URLs: []string{server.URL + "/lists/ads.txt"}, Dir: dir, Interval: time.Hour, Client: server.Client(),
		Validate: func(b []byte) error {
			if strings.Contains(string(b), "invalid") {
				return errors.New("bad line")
			}

			return nil
		},
		OnChange: func() { changes++ },
	})
	if err != nil {
		t.Fatal(err)
	}

	sub.Update(t.Context())
	files, _ := filepath.Glob(filepath.Join(dir, "ads-*.txt"))
	if len(files) != 1 || changes != 1 {
		t.Fatalf("after the first Update: files = %v, changes = %d, want one file and one change", files, changes)
	}

	sub.Update(t.Context())
	if changes != 1 {
		t.Errorf("Update with an unchanged list reported %d changes, want still 1", changes)
	}

	etag, body = `"v2"`, "||ads.example.com^\n||more.example.com^\n"
	sub.Update(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) != body || changes != 2 {
		t.Errorf("after the list changed: file = %q, changes = %d, want the new body and 2 changes", got, changes)
	}

	etag, body = `"v3"`, "invalid"
	sub.Update(t.Context())
	if got, _ := os.ReadFile(files[0]); string(got) == "invalid" || changes != 2 {
		t.Errorf("an invalid list replaced the working copy: file = %q, changes = %d", got, changes)
	}
}

func TestUpdateKeepsCopyWhenServerFails(t *testing.T) {
	status := http.StatusOK
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	sub, err := New(Config{URLs: []string{server.URL + "/a.txt"}, Dir: dir, Interval: time.Hour, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	sub.Update(t.Context())
	status = http.StatusInternalServerError
	sub.Update(t.Context())

	files, _ := filepath.Glob(filepath.Join(dir, "a-*.txt"))
	if len(files) != 1 {
		t.Errorf("after a server error files = %v, want the earlier copy kept", files)
	}
}

func TestUpdateRefusesOversizedLists(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a\n", maxBytes)))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	sub, err := New(Config{URLs: []string{server.URL + "/big.txt"}, Dir: dir, Interval: time.Hour, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	sub.Update(t.Context())
	if files, _ := filepath.Glob(filepath.Join(dir, "*.txt")); len(files) != 0 {
		t.Errorf("an oversized list was saved: %v", files)
	}
}

func TestStatusRemembersEachCheck(t *testing.T) {
	status, body := http.StatusOK, "||ads.example.com^\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	dir, raw := t.TempDir(), server.URL+"/a.txt"
	sub, err := New(Config{URLs: []string{raw}, Dir: dir, Interval: time.Hour, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	if got := sub.Status(); len(got) != 1 || got[0].URL != raw || !got[0].LastChecked.IsZero() || got[0].Bytes != 0 {
		t.Fatalf("Status() before any check = %+v, want one unchecked URL without a copy", got)
	}

	sub.Update(t.Context())
	first := sub.Status()[0]
	if first.LastChecked.IsZero() || first.LastChanged.IsZero() || first.Bytes != int64(len(body)) || first.Error != "" {
		t.Fatalf("Status() after a good check = %+v, want it checked and changed, %d bytes and no error", first, len(body))
	}

	status = http.StatusInternalServerError
	sub.Update(t.Context())
	failed := sub.Status()[0]
	if !strings.Contains(failed.Error, "500") || failed.Bytes != first.Bytes || !failed.LastChanged.Equal(first.LastChanged) || failed.LastChecked.Before(first.LastChecked) {
		t.Errorf("Status() after a failed check = %+v, want the error and the earlier copy's size and time", failed)
	}

	status = http.StatusOK
	sub.Update(t.Context())
	if got := sub.Status()[0]; got.Error != "" {
		t.Errorf("Status() after a later good check has error %q, want it cleared", got.Error)
	}

	restarted, err := New(Config{URLs: []string{raw}, Dir: dir, Interval: time.Hour, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	if got := restarted.Status()[0]; got.Bytes != int64(len(body)) || got.LastChanged.IsZero() || !got.LastChecked.IsZero() {
		t.Errorf("Status() after a restart = %+v, want the saved copy's size and time, not yet checked", got)
	}
}

func TestUpdateSkipsWhileAnotherRuns(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	t.Cleanup(server.Close)

	sub, err := New(Config{URLs: []string{server.URL + "/a.txt"}, Dir: t.TempDir(), Interval: time.Hour, Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan bool)
	go func() { done <- sub.Update(t.Context()) }()

	<-entered
	if sub.Update(t.Context()) {
		t.Error("Update during another Update = true, want false")
	}

	close(release)
	if !<-done {
		t.Error("the first Update = false, want true")
	}
}

func TestNewRemovesCopiesOfURLsNoLongerConfigured(t *testing.T) {
	dir := t.TempDir()
	kept := "https://lists.example.com/kept.txt"
	sub, err := New(Config{URLs: []string{kept}, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}

	keptBase := sub.filePath(kept)
	files := []string{keptBase + ".txt", keptBase + ".json", filepath.Join(dir, "dropped-0123abcd.txt"), filepath.Join(dir, "dropped-0123abcd.json")}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("||example.com^"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := New(Config{URLs: []string{kept}, Dir: dir}); err != nil {
		t.Fatal(err)
	}

	for i, file := range files {
		_, err := os.Stat(file)
		if exists := err == nil; exists != (i < 2) {
			t.Errorf("%s exists = %v after restart, want %v", filepath.Base(file), exists, i < 2)
		}
	}
}
