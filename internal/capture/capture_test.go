package capture

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestCaptureSavesDecodedBodiesAndLeavesTheResponseReadable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	r, err := New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	gz := response(t, "https://api.example.com/v1/browse?token=secret", "application/x-protobuf", "gzip", gzipped(t, "hello"))
	r.Capture(gz)
	if forwarded, _ := io.ReadAll(gz.Body); !bytes.Equal(forwarded, gzipped(t, "hello")) {
		t.Errorf("forwarded body changed after capture: %q", forwarded)
	}

	r.Capture(response(t, "https://api.example.com/v1/other", "application/json", "", []byte("plain")))
	r.Capture(response(t, "https://api.example.com/v1/other", "video/mp4", "", []byte("media")))
	r.Capture(response(t, "https://api.example.com/v1/zstd", "application/json", "zstd", []byte("packed")))

	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	got := map[string]string{}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		name := filepath.Base(f)
		got[name[strings.Index(name, "-")+1:]] = string(data)
	}

	want := map[string]string{"api.example.com-v1_browse.bin": "hello", "api.example.com-v1_other.bin": "plain", "api.example.com-v1_zstd-zstd.bin": "packed"}
	if len(got) != len(want) {
		t.Fatalf("saved %v, want %v (media must be skipped)", got, want)
	}

	for name, body := range want {
		if got[name] != body {
			t.Errorf("%s = %q, want %q", name, got[name], body)
		}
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
