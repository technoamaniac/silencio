// Package capture saves intercepted response bodies to disk so ruleset authors can find the field numbers and markers to match.
package capture

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// maxBody is the largest response saved; bigger ones pass through unrecorded.
const maxBody = 16 << 20

// maxSameName is how many responses with the same name in the same millisecond are kept.
const maxSameName = 100

// maxName is the most characters of the path kept in a file name, so it stays under file system limits.
const maxName = 120

var unsafeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Recorder writes each response it is shown to one file in a directory; it is safe for concurrent use.
type Recorder struct {
	dir string
	log *slog.Logger
	now func() time.Time
}

// New returns a Recorder saving into dir, which it creates readable only by its owner.
func New(dir string, log *slog.Logger) (*Recorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating capture directory: %w", err)
	}

	return &Recorder{dir: dir, log: log, now: time.Now}, nil
}

// Capture arranges for resp's body to be saved, gunzipped when it was gzipped, as <unix ms>-<host>-<path, slashes as underscores>.bin once it has been read to the end, copying it as it passes so the body still streams.
// Media, failed and oversized responses are skipped.
func (r *Recorder) Capture(resp *http.Response) {
	contentType := resp.Header.Get("Content-Type")
	media := strings.HasPrefix(contentType, "video/") || strings.HasPrefix(contentType, "audio/") || strings.HasPrefix(contentType, "image/") || strings.HasPrefix(contentType, "font/")
	if resp.StatusCode != http.StatusOK || media || resp.ContentLength > maxBody || resp.Body == nil {
		return
	}

	encoding := resp.Header.Get("Content-Encoding")
	name := fmt.Sprintf("%d-%s-%s", r.now().UnixMilli(), unsafeName.ReplaceAllString(resp.Request.Host, "_"), pathName(resp.Request.URL.Path))
	if encoding != "" && encoding != "gzip" {
		name += "-" + unsafeName.ReplaceAllString(encoding, "_") // Not decodable here, so saved as received.
	}

	resp.Body = &copier{ReadCloser: resp.Body, done: func(body []byte) { r.saveDecoded(name, encoding, body) }}
}

// saveDecoded gunzips body if encoding is gzip and saves it, logging what goes wrong, since nothing waits on it.
func (r *Recorder) saveDecoded(name, encoding string, body []byte) {
	if encoding == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return
		}

		// Bounded like the compressed body, so a small gzip bomb can't exhaust memory.
		if body, err = io.ReadAll(io.LimitReader(zr, maxBody+1)); err != nil || len(body) > maxBody {
			return
		}
	}

	if err := r.save(name, body); err != nil {
		r.log.Warn("could not save captured response", "file", name, "err", err)
	}
}

// save writes body to name.bin through an os.Root, so no name, however it was built, can write outside the directory, numbering the name when two responses share it.
func (r *Recorder) save(name string, body []byte) error {
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return err
	}

	defer root.Close()

	// Creating only new files, as os.CreateTemp does, keeps both responses and avoids racing another write of the same file.
	file, err := root.OpenFile(name+".bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	for n := 2; errors.Is(err, fs.ErrExist) && n <= maxSameName; n++ {
		file, err = root.OpenFile(fmt.Sprintf("%s-%d.bin", name, n), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}

	if err != nil {
		return err
	}

	_, err = file.Write(body)

	return errors.Join(err, file.Close())
}

// pathName turns a URL path into a file name part, without the query, so the file says which endpoint it came from.
func pathName(urlPath string) string {
	name := strings.Trim(unsafeName.ReplaceAllString(urlPath, "_"), "_")
	if name == "" {
		return "index"
	}

	return name[:min(len(name), maxName)]
}

// copier passes a body through unchanged, keeping a copy of up to maxBody bytes that it hands to done when the body is closed after being read to the end.
type copier struct {
	io.ReadCloser
	kept     bytes.Buffer
	complete bool // The body was read to the end.
	tooBig   bool // The body outgrew maxBody, so no copy is kept.
	done     func(body []byte)
}

func (c *copier) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	switch {
	case c.tooBig:
	case c.kept.Len()+n > maxBody:
		c.tooBig, c.kept = true, bytes.Buffer{}
	default:
		c.kept.Write(p[:n])
	}

	if err == io.EOF {
		c.complete = true
	}

	return n, err
}

// Close closes the body and then saves the copy, so the client has the whole body before the file is written.
func (c *copier) Close() error {
	err := c.ReadCloser.Close()
	if c.complete && !c.tooBig && c.done != nil {
		c.done(c.kept.Bytes())
		c.done = nil
	}

	return err
}
