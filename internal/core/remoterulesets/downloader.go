// Package remoterulesets keeps the host lists named by URL downloaded and up to date, and remembers in the database how each check went.
package remoterulesets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/domains"
	"github.com/technoamaniac/silencio/internal/limits"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

const (
	// defaultMaxBytes leaves room for the largest lists, which hold millions of hosts.
	defaultMaxBytes = 256 << 20
	// fetchTimeout is long enough to download defaultMaxBytes over a slow line.
	fetchTimeout = 5 * time.Minute
)

// errUnchanged stops saving a download that is the same as the saved copy.
var errUnchanged = errors.New("unchanged")

// Config holds what a Downloader needs; Client and Log default to sensible values when nil.
type Config struct {
	URLs   []string
	Dir    string // Where the downloaded files are kept as <name>-<hash>.txt.
	DB     *db.Client
	Client *http.Client
	Log    *slog.Logger
}

// Downloader downloads each URL into Dir and records how each check went; it is safe for concurrent use.
type Downloader struct {
	cfg      *Config
	now      func() time.Time
	maxBytes int64 // The largest download saved.
}

// New returns a Downloader and forgets the saved copies of URLs no longer listed, failing if a URL isn't HTTPS, since a list decides which sites are blocked and must not be tampered with in transit, or if more than limits.RemoteRulesets are listed.
func New(ctx context.Context, cfg *Config) (*Downloader, error) {
	if len(cfg.URLs) > limits.RemoteRulesets {
		return nil, fmt.Errorf("%d remote rulesets listed, more than the %d silencio downloads", len(cfg.URLs), limits.RemoteRulesets)
	}

	for i, raw := range cfg.URLs {
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("remote ruleset %q: use an https:// URL", raw)
		}

		if slices.Contains(cfg.URLs[:i], raw) {
			return nil, fmt.Errorf("remote ruleset %q is listed twice", raw)
		}
	}

	if cfg.Client == nil {
		cfg.Client = &http.Client{
			Timeout: fetchTimeout,
			CheckRedirect: func(req *http.Request, _ []*http.Request) error {
				if req.URL.Scheme != "https" {
					return errors.New("redirected away from https")
				}

				return nil
			},
		}
	}

	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}

	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, err
	}

	d := &Downloader{cfg: cfg, now: time.Now, maxBytes: defaultMaxBytes}
	if err := d.sync(ctx); err != nil {
		return nil, err
	}

	return d, nil
}

// Refresh downloads every URL once, and must not run twice at once; a URL that fails keeps its previous copy.
func (d *Downloader) Refresh(ctx context.Context) {
	stored, err := d.cfg.DB.RemoteRulesets.GetRemoteRulesets(ctx)
	if err != nil {
		d.cfg.Log.Warn("could not read remote rulesets", "err", err)

		return
	}

	for _, remote := range stored {
		err := d.fetch(ctx, remote)
		// A pass cut short by shutdown says nothing about the URL, so it isn't recorded.
		if ctx.Err() != nil {
			break
		}

		checked := d.now()
		remote.LastChecked, remote.Error = &checked, ""
		if err != nil {
			remote.Error = err.Error()
			d.cfg.Log.Warn("could not refresh remote ruleset", "key", remote.Key, "err", err)
		}

		if _, err := d.cfg.DB.RemoteRulesets.Update(ctx, []*models.RemoteRuleset{remote}); err != nil {
			d.cfg.Log.Warn("could not save how a remote ruleset was checked", "key", remote.Key, "err", err)
		}
	}
}

// Keys returns the key of each URL's saved copy, in the order the URLs are listed.
func (d *Downloader) Keys() []string {
	keys := make([]string, len(d.cfg.URLs))
	for i, raw := range d.cfg.URLs {
		keys[i] = keyFor(raw)
	}

	return keys
}

// sync makes the stored remote rulesets and the saved files match the URLs listed, so a copy left from a URL no longer listed is not loaded and its hosts are not intercepted.
func (d *Downloader) sync(ctx context.Context) error {
	stored, err := d.cfg.DB.RemoteRulesets.GetRemoteRulesets(ctx)
	if err != nil {
		return err
	}

	byURL := make(map[string]*models.RemoteRuleset, len(stored))
	for _, remote := range stored {
		byURL[remote.URL] = remote
	}

	listed := make(map[string]bool, len(d.cfg.URLs))
	keep := map[string]bool{}
	var save []*models.RemoteRuleset
	for _, raw := range d.cfg.URLs {
		listed[raw] = true
		remote, known := byURL[raw]
		if !known {
			remote = &models.RemoteRuleset{URL: raw, Key: keyFor(raw)}
			save = append(save, remote)
		}

		keep[remote.Key] = true

		// Without its file a saved copy has nothing to compare with, so everything remembered about it goes.
		if _, err := os.Stat(d.file(remote.Key)); err != nil && (remote.Bytes != 0 || remote.ETag != "" || remote.LastModified != "" || remote.LastChanged != nil) {
			remote.ETag, remote.LastModified, remote.LastChanged, remote.Bytes = "", "", nil, 0
			save = append(save, remote)
		}
	}

	if len(save) > 0 {
		if _, err := d.cfg.DB.RemoteRulesets.Update(ctx, save); err != nil {
			return err
		}
	}

	for _, remote := range stored {
		if listed[remote.URL] {
			continue
		}

		if err := d.cfg.DB.RemoteRulesets.Delete(ctx, remote.URL); err != nil {
			return err
		}
	}

	// A download cut short by a crash leaves its temporary file, as large as the list.
	if err := atomicfile.RemoveTemps(d.cfg.Dir); err != nil {
		return fmt.Errorf("removing unfinished downloads: %w", err)
	}

	files, err := filepath.Glob(filepath.Join(d.cfg.Dir, "*.txt"))
	if err != nil {
		return err
	}

	for _, file := range files {
		if keep[strings.TrimSuffix(filepath.Base(file), ".txt")] {
			continue
		}

		if err := os.Remove(file); err != nil {
			return fmt.Errorf("removing an unlisted remote ruleset: %w", err)
		}

		d.cfg.Log.Info("removed remote ruleset no longer listed", "file", filepath.Base(file))
	}

	return nil
}

// fetch downloads remote's URL if it changed and saves it, updating remote; a download that isn't a host list never replaces the saved copy.
func (d *Downloader) fetch(ctx context.Context, remote *models.RemoteRuleset) error {
	file := d.file(remote.Key)
	saved, statErr := os.Stat(file)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, remote.URL, nil)
	if err != nil {
		return err
	}

	// Without the saved copy, ask for the whole file again.
	if statErr == nil {
		if remote.ETag != "" {
			req.Header.Set("If-None-Match", remote.ETag)
		}

		if remote.LastModified != "" {
			req.Header.Set("If-Modified-Since", remote.LastModified)
		}
	}

	resp, err := d.cfg.Client.Do(req)
	if urlErr := (*url.Error)(nil); errors.As(err, &urlErr) {
		return fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err) // Without the URL, which may hold an access token and ends up in logs.
	}

	if err != nil {
		return err
	}

	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server answered %s", resp.Status)
	}

	// The download goes straight to disk and is read back from there, so a list of millions of hosts is never held in memory.
	var size int64
	err = atomicfile.WriteFunc(file, 0o644, func(f *os.File) error {
		sum := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(resp.Body, d.maxBytes+1))
		size = n
		switch {
		case err != nil:
			return err
		case size > d.maxBytes:
			return fmt.Errorf("larger than %d MiB", d.maxBytes>>20)
		case statErr == nil && saved.Size() == size && hasSum(file, sum.Sum(nil)):
			return errUnchanged
		}

		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}

		list, err := ruleset.LoadHostList("remote", f, func(string, domains.Kind) bool { return true })
		switch {
		case err != nil:
			return fmt.Errorf("not a list of sites, keeping the previous copy: %w", err)
		case list.Entries == 0:
			return errors.New("lists no sites, keeping the previous copy")
		}

		return nil
	})
	unchanged := errors.Is(err, errUnchanged)
	if err != nil && !unchanged {
		return err
	}

	remote.ETag, remote.LastModified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if unchanged {
		return nil
	}

	changed := d.now()
	remote.LastChanged, remote.Bytes = &changed, size
	d.cfg.Log.Info("refreshed remote ruleset", "key", remote.Key, "bytes", size)

	return nil
}

// file returns the path of the saved ruleset with key.
func (d *Downloader) file(key string) string {
	return filepath.Join(d.cfg.Dir, key+".txt")
}

// keyFor returns the key for raw: its last path segment plus a hash, so two lists named alike don't collide and the key never holds the URL, which may hold an access token.
func keyFor(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	name := "list"
	if u, err := url.Parse(raw); err == nil {
		if segment := strings.TrimSuffix(path.Base(u.Path), path.Ext(u.Path)); segment != "" && segment != "." && segment != "/" {
			name = segment
		}
	}

	return safeName(name) + "-" + hex.EncodeToString(sum[:4])
}

// hasSum reports whether the file at path has the SHA-256 sum.
func hasSum(path string, sum []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}

	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return false
	}

	return bytes.Equal(hash.Sum(nil), sum)
}

// safeName keeps letters, digits, dashes and underscores, so a URL can't pick a path outside Dir.
func safeName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '_'
	}, name)
}
