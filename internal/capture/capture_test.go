package capture

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/limits"
)

func response(t *testing.T, url, contentType, encoding string, body []byte) *http.Response {
	t.Helper()
	req := httptest.NewRequest("POST", url, nil)
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Type", contentType)
	if encoding != "" {
		recorder.Header().Set("Content-Encoding", encoding)
	}

	_, _ = recorder.Write(body)
	resp := recorder.Result()
	resp.Request = req

	return resp
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	zw.Close()

	return buf.Bytes()
}

// watched is a body that notes whether it has been read.
type watched struct {
	io.ReadCloser
	read bool
}

func (w *watched) Read(p []byte) (int, error) {
	w.read = true

	return w.ReadCloser.Read(p)
}

func TestCapture(t *testing.T) {
	tests := []struct {
		name        string
		url         string
		contentType string
		encoding    string
		body        []byte
		times       int  // How many such responses arrive in the same millisecond.
		stopEarly   bool // The client hangs up after the first byte.
		want        map[string]string
	}{
		{name: "gzip saved decoded", url: "https://api.example.com/v1/browse?token=secret", contentType: "application/x-protobuf", encoding: "gzip", body: gzipped(t, "hello"), want: map[string]string{"api.example.com-v1_browse.bin": "hello"}},
		{name: "plain", url: "https://api.example.com/v1/other", contentType: "application/json", body: []byte("plain"), want: map[string]string{"api.example.com-v1_other.bin": "plain"}},
		{name: "undecodable saved as received", url: "https://api.example.com/v1/zstd", contentType: "application/json", encoding: "zstd", body: []byte("packed"), want: map[string]string{"api.example.com-v1_zstd-zstd.bin": "packed"}},
		{name: "media skipped", url: "https://api.example.com/v1/other", contentType: "video/mp4", body: []byte("media"), want: map[string]string{}},
		{name: "same name numbered", url: "https://api.example.com/v1/other", contentType: "application/json", body: []byte("plain"), times: 2, want: map[string]string{"api.example.com-v1_other.bin": "plain", "api.example.com-v1_other-2.bin": "plain"}},
		{name: "unfinished body skipped", url: "https://api.example.com/v1/other", contentType: "application/json", body: []byte("plain"), stopEarly: true, want: map[string]string{}},
		{name: "oversized body skipped", url: "https://media.example.com/stream", contentType: "application/vnd.example", body: make([]byte, limits.CapturedBody+1), want: map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "captures")
			r, err := New(dir, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}

			r.now = func() time.Time { return time.UnixMilli(1) }
			for range max(tt.times, 1) {
				resp := response(t, tt.url, tt.contentType, tt.encoding, tt.body)
				resp.ContentLength = -1 // As a streamed response, whose size is known only at its end.
				body := &watched{ReadCloser: resp.Body}
				resp.Body = body
				r.Capture(resp)
				if body.read {
					t.Fatal("Capture read the body before it was forwarded, want it streamed")
				}

				forwarded := make([]byte, 1)
				if !tt.stopEarly {
					forwarded, _ = io.ReadAll(resp.Body)
				} else {
					_, _ = io.ReadFull(resp.Body, forwarded)
				}

				resp.Body.Close()
				if !tt.stopEarly && !bytes.Equal(forwarded, tt.body) {
					t.Errorf("forwarded body changed by capture: %d bytes, want %d", len(forwarded), len(tt.body))
				}
			}

			files, _ := filepath.Glob(filepath.Join(r.Dir(), "*"))
			got := map[string]string{}
			for _, f := range files {
				data, _ := os.ReadFile(f)
				name := filepath.Base(f)
				got[name[strings.Index(name, "-")+1:]] = string(data)
			}

			if !maps.Equal(got, tt.want) {
				t.Errorf("saved %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNew(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old, recent := now.Add(-keepRuns-time.Hour).Format(runLayout), now.Add(-time.Hour).Format(runLayout)
	for _, folder := range []string{old, recent, "notes"} {
		if err := os.MkdirAll(filepath.Join(dir, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, old+".bin"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	entries, _ := os.ReadDir(dir)
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}

	want := []string{filepath.Base(r.Dir()), old + ".bin", recent, "notes"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("after New, %s holds %v, want %v: only runs older than %s deleted, and a folder for this run", dir, got, want, keepRuns)
	}
}

func TestPathName(t *testing.T) {
	tests := []struct {
		name, path, want string
	}{
		{"nested", "/v1/browse", "v1_browse"},
		{"root", "/", "index"},
		{"empty", "", "index"},
		{"unsafe characters", "/a b/c%2Fd", "a_b_c_2Fd"},
		{"long", "/" + strings.Repeat("x", 300), strings.Repeat("x", maxName)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pathName(tt.path); got != tt.want {
				t.Errorf("pathName(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}
