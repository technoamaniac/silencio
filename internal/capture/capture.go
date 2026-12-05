// Package capture saves intercepted response bodies to disk so ruleset authors can find the field numbers and markers to match.
package capture

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// maxBody is the largest response saved; bigger ones pass through unrecorded.
const maxBody = 16 << 20

// maxName is the most characters of the path kept in a file name, so it stays under file system limits.
const maxName = 120

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Recorder writes each response it is shown to one file in a directory; it is safe for concurrent use.
type Recorder struct {
	dir string
	log *slog.Logger
}

// New returns a Recorder saving into dir, which it creates readable only by its owner.
func New(dir string, log *slog.Logger) (*Recorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating capture directory: %w", err)
	}

	return &Recorder{dir: dir, log: log}, nil
}

// Capture saves resp's body, gunzipped when it was gzipped, as <unix ms>-<host>-<path, slashes as underscores>.bin, and leaves resp readable as before.
// Media, failed and oversized responses are skipped.
func (r *Recorder) Capture(resp *http.Response) {
	contentType := resp.Header.Get("Content-Type")
	media := strings.HasPrefix(contentType, "video/") || strings.HasPrefix(contentType, "audio/") || strings.HasPrefix(contentType, "image/") || strings.HasPrefix(contentType, "font/")
	if resp.StatusCode != http.StatusOK || media || resp.ContentLength > maxBody || resp.Body == nil {
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	rest := resp.Body
	resp.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(body), rest), Closer: rest}
	if err != nil || len(body) > maxBody {
		return
	}

	suffix := ""
	switch encoding := resp.Header.Get("Content-Encoding"); encoding {
	case "":
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return
		}

		// Bounded like the compressed body, so a small gzip bomb can't exhaust memory.
		if body, err = io.ReadAll(io.LimitReader(zr, maxBody+1)); err != nil || len(body) > maxBody {
			return
		}
	default:
		suffix = "-" + unsafeName.ReplaceAllString(encoding, "_") // Not decodable here, so saved as received.
	}

	name := fmt.Sprintf("%d-%s-%s%s.bin", time.Now().UnixMilli(), unsafeName.ReplaceAllString(resp.Request.Host, "_"), pathName(resp.Request.URL.Path), suffix)
	if err := r.save(name, body); err != nil {
		r.log.Warn("could not save captured response", "file", name, "err", err)
	}
}

// save writes body to name through an os.Root, so no name, however it was built, can write outside the directory.
func (r *Recorder) save(name string, body []byte) error {
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return err
	}

	defer root.Close()

	return root.WriteFile(name, body, 0o600)
}

// pathName turns a URL path into a file name part, without the query, so the file says which endpoint it came from.
func pathName(urlPath string) string {
	name := strings.Trim(unsafeName.ReplaceAllString(urlPath, "_"), "_")
	if name == "" {
		return "index"
	}

	return name[:min(len(name), maxName)]
}

// readCloser reads from one reader and closes another, so the body replacing resp.Body still closes the original.
type readCloser struct {
	io.Reader
	io.Closer
}
