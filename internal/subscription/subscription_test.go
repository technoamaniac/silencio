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
