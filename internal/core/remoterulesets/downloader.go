// Package remoterulesets keeps the rulesets named by URL downloaded and up to date, and remembers in the database how each check went.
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
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

const (
	maxBytes     = 8 << 20
	fetchTimeout = 30 * time.Second
)

// Config holds what a Downloader needs; Client and Log default to sensible values when nil.
type Config struct {
	URLs        []string
	TrustedURLs []string        // Downloaded like URLs, and the only remote rulesets whose rules may edit response bodies.
	Dir         string          // Where the downloaded files are kept as <name>-<hash>.txt.
	Interval    time.Duration   // How often every URL is checked.
	Loader      *ruleset.Loader // Rejects a download that isn't a valid ruleset, so it never replaces a working copy.
	DB          *db.Client
	OnChange    func() // Called after a pass that changed any file.
	Client      *http.Client
	Log         *slog.Logger
}

// Downloader downloads each URL into Dir and records how each check went; it is safe for concurrent use.
type Downloader struct {
	cfg      *Config
	now      func() time.Time
	updating atomic.Bool     // Set while a pass runs, so two passes never write the same files.
	urls     []string        // URLs and TrustedURLs.
	trusted  map[string]bool // The keys of TrustedURLs.
}

// New returns a Downloader and forgets the saved copies of URLs no longer listed, failing if a URL isn't HTTPS, since a ruleset can make silencio decrypt hosts and must not be tampered with in transit.
func New(ctx context.Context, cfg *Config) (*Downloader, error) {
	urls := slices.Concat(cfg.URLs, cfg.TrustedURLs)
	for i, raw := range urls {
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("remote ruleset %q: use an https:// URL", raw)
		}

		if slices.Contains(urls[:i], raw) {
			return nil, fmt.Errorf("remote ruleset %q is listed twice", raw)
		}
	}

	trusted := make(map[string]bool, len(cfg.TrustedURLs))
	for _, raw := range cfg.TrustedURLs {
		trusted[keyFor(raw)] = true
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

	d := &Downloader{cfg: cfg, now: time.Now, urls: urls, trusted: trusted}
	if err := d.sync(ctx); err != nil {
		return nil, err
	}

	return d, nil
}

// IsTrusted reports whether the remote ruleset saved under key came from TrustedURLs, so its rules may edit response bodies.
func (d *Downloader) IsTrusted(key string) bool {
	return d.trusted[key]
}

// Run updates every URL now and then every Interval, until ctx is cancelled.
func (d *Downloader) Run(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Interval)
	defer ticker.Stop()

	for {
		d.Refresh(ctx)

		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// Refresh downloads every URL once and calls OnChange if any file changed; a URL that fails keeps its previous copy.
// It returns false, downloading nothing, while another Refresh is still running.
func (d *Downloader) Refresh(ctx context.Context) bool {
	if !d.updating.CompareAndSwap(false, true) {
		return false
	}

	defer d.updating.Store(false)

	stored, err := d.cfg.DB.RemoteRulesets.GetRemoteRulesets(ctx)
	if err != nil {
		d.cfg.Log.Warn("could not read remote rulesets", "err", err)

		return true
	}

	changed := false
	for _, remote := range stored {
		updated, err := d.fetch(ctx, remote)
		// A pass cut short by shutdown or a closed request says nothing about the URL, so it isn't recorded.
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

		changed = changed || updated
	}

	if changed && d.cfg.OnChange != nil {
		d.cfg.OnChange()
	}

	return true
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

	listed := make(map[string]bool, len(d.urls))
	keep := map[string]bool{}
	var save []*models.RemoteRuleset
	for _, raw := range d.urls {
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

// fetch downloads remote's URL if it changed and saves it, updating remote and reporting whether the saved file changed.
func (d *Downloader) fetch(ctx context.Context, remote *models.RemoteRuleset) (bool, error) {
	file := d.file(remote.Key)
	existing, readErr := os.ReadFile(file)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, remote.URL, nil)
	if err != nil {
		return false, err
	}

	// Without the saved copy, ask for the whole file again.
	if readErr == nil {
		if remote.ETag != "" {
			req.Header.Set("If-None-Match", remote.ETag)
		}

		if remote.LastModified != "" {
			req.Header.Set("If-Modified-Since", remote.LastModified)
		}
	}

	resp, err := d.cfg.Client.Do(req)
	if urlErr := (*url.Error)(nil); errors.As(err, &urlErr) {
		return false, fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err) // Without the URL, which may hold an access token and ends up in logs.
	}

	if err != nil {
		return false, err
	}

	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return false, nil
	}

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("server answered %s", resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return false, err
	}

	if len(body) > maxBytes {
		return false, fmt.Errorf("larger than %d MiB", maxBytes>>20)
	}

	loader := d.cfg.Loader
	if !d.IsTrusted(remote.Key) {
		loader = loader.Untrusted()
	}

	if _, err := loader.Load("remote", bytes.NewReader(body)); err != nil {
		return false, fmt.Errorf("not a valid ruleset, keeping the previous copy: %w", err)
	}

	remote.ETag, remote.LastModified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if readErr == nil && bytes.Equal(existing, body) {
		return false, nil
	}

	if err := atomicfile.Write(file, body, 0o644); err != nil {
		return false, err
	}

	changed := d.now()
	remote.LastChanged, remote.Bytes = &changed, int64(len(body))
	d.cfg.Log.Info("refreshed remote ruleset", "key", remote.Key, "bytes", len(body))

	return true, nil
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

// safeName keeps letters, digits, dashes and underscores, so a URL can't pick a path outside Dir.
func safeName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '_'
	}, name)
}
