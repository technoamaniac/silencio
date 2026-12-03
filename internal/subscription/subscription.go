// Package subscription keeps copies of ruleset files published at HTTPS URLs up to date.
package subscription

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/technoamaniac/silencio/internal/atomicfile"
)

const (
	maxBytes     = 8 << 20
	fetchTimeout = 30 * time.Second
)

// Config holds what a Subscriber needs; Client and Log default to sensible values when nil.
type Config struct {
	URLs     []string
	Dir      string                  // Where the downloaded files are kept as <name>-<hash>.txt.
	Interval time.Duration           // How often every URL is checked.
	Validate func(body []byte) error // Rejects a download that isn't a valid ruleset, so it never replaces a working copy.
	OnChange func()                  // Called after a pass that changed any file.
	Client   *http.Client
	Log      *slog.Logger
}

// Subscriber downloads each URL into Dir and remembers how each check went; it is safe for concurrent use.
type Subscriber struct {
	cfg      Config
	updating atomic.Bool // Set while a pass runs, so two passes never write the same files.

	mu     sync.RWMutex
	status map[string]Status // By URL.
}

// Status is how the last check of one URL went; it lives in memory and starts from the saved copy, if any.
type Status struct {
	URL         string
	Key         string    // The saved copy's file name without its extension, to match it with the ruleset loaded from it.
	LastChecked time.Time // Zero until the first check since silencio started.
	LastChanged time.Time // When the saved copy last changed; zero if there is none.
	Bytes       int64     // Size of the saved copy.
	Error       string    // Why the last check failed; empty after one that succeeded.
}

// validators remember the server's answer so the next request can ask "has it changed?".
type validators struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
}

// New returns a Subscriber and deletes the saved copies of URLs no longer listed, failing if a URL isn't HTTPS, since a ruleset can make silencio decrypt hosts and must not be tampered with in transit.
func New(cfg Config) (*Subscriber, error) {
	for _, raw := range cfg.URLs {
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("subscription %q: use an https:// URL", raw)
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

	s := &Subscriber{cfg: cfg, status: make(map[string]Status, len(cfg.URLs))}
	configured := map[string]bool{}
	for _, raw := range cfg.URLs {
		changed, size := s.savedCopy(raw)
		s.status[raw] = Status{URL: raw, Key: filepath.Base(s.filePath(raw)), LastChanged: changed, Bytes: size}
		configured[s.filePath(raw)] = true
	}

	// A copy left from a URL no longer configured would still be loaded, and keep its hosts intercepted.
	for _, ext := range []string{".txt", ".json"} {
		saved, err := filepath.Glob(filepath.Join(cfg.Dir, "*"+ext))
		if err != nil {
			return nil, err
		}

		for _, file := range saved {
			if configured[strings.TrimSuffix(file, ext)] {
				continue
			}

			if err := os.Remove(file); err != nil {
				return nil, fmt.Errorf("removing unsubscribed ruleset: %w", err)
			}

			cfg.Log.Info("removed ruleset no longer subscribed to", "file", filepath.Base(file))
		}
	}

	return s, nil
}

// Status returns how the last check of each URL went, in the order the URLs were configured.
func (s *Subscriber) Status() []Status {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := make([]Status, 0, len(s.cfg.URLs))
	for _, raw := range s.cfg.URLs {
		list = append(list, s.status[raw])
	}

	return list
}

// Run updates every URL now and then every Interval, until ctx is cancelled.
func (s *Subscriber) Run(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()

	for {
		s.Update(ctx)

		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// Update checks every URL once and calls OnChange if any file changed; a URL that fails keeps its previous copy.
// It returns false, checking nothing, while another Update is still running.
func (s *Subscriber) Update(ctx context.Context) bool {
	if !s.updating.CompareAndSwap(false, true) {
		return false
	}

	defer s.updating.Store(false)

	changed := false
	for _, raw := range s.cfg.URLs {
		updated, err := s.fetch(ctx, raw)
		// A pass cut short by shutdown or a closed request says nothing about the URL, so it isn't recorded.
		if ctx.Err() != nil {
			break
		}

		s.record(raw, err)
		if err != nil {
			s.cfg.Log.Warn("could not update ruleset subscription", "key", filepath.Base(s.filePath(raw)), "err", err)

			continue
		}

		changed = changed || updated
	}

	if changed && s.cfg.OnChange != nil {
		s.cfg.OnChange()
	}

	return true
}

// record notes that raw was just checked, with err if the check failed, and reads the saved copy's size and age.
func (s *Subscriber) record(raw string, err error) {
	changed, size := s.savedCopy(raw)
	st := Status{URL: raw, Key: filepath.Base(s.filePath(raw)), LastChecked: time.Now(), LastChanged: changed, Bytes: size}
	if err != nil {
		st.Error = err.Error()
	}

	s.mu.Lock()
	s.status[raw] = st
	s.mu.Unlock()
}

// savedCopy returns when raw's saved copy was last written and its size, or zeros if there is none.
func (s *Subscriber) savedCopy(raw string) (time.Time, int64) {
	info, err := os.Stat(s.filePath(raw) + ".txt")
	if err != nil {
		return time.Time{}, 0
	}

	return info.ModTime(), info.Size()
}

// fetch downloads one URL if it changed and saves it, reporting whether the saved file changed.
func (s *Subscriber) fetch(ctx context.Context, raw string) (bool, error) {
	base := s.filePath(raw)
	var known validators
	if data, err := os.ReadFile(base + ".json"); err == nil {
		_ = json.Unmarshal(data, &known)
	}

	existing, readErr := os.ReadFile(base + ".txt")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return false, err
	}

	// Without the saved copy, ask for the whole file again.
	if readErr == nil && known.URL == raw {
		if known.ETag != "" {
			req.Header.Set("If-None-Match", known.ETag)
		}

		if known.LastModified != "" {
			req.Header.Set("If-Modified-Since", known.LastModified)
		}
	}

	resp, err := s.cfg.Client.Do(req)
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

	if s.cfg.Validate != nil {
		if err := s.cfg.Validate(body); err != nil {
			return false, fmt.Errorf("not a valid ruleset, keeping the previous copy: %w", err)
		}
	}

	meta, err := json.Marshal(validators{URL: raw, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")})
	if err != nil {
		return false, err
	}

	if err := atomicfile.Write(base+".json", meta, 0o644); err != nil {
		return false, err
	}

	if readErr == nil && bytes.Equal(existing, body) {
		return false, nil
	}

	if err := atomicfile.Write(base+".txt", body, 0o644); err != nil {
		return false, err
	}

	s.cfg.Log.Info("updated ruleset subscription", "key", filepath.Base(base), "bytes", len(body))

	return true, nil
}

// filePath returns the path for raw's files without an extension: its last path segment plus a hash, so two lists named alike don't collide.
func (s *Subscriber) filePath(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	name := "list"
	if u, err := url.Parse(raw); err == nil {
		if segment := strings.TrimSuffix(path.Base(u.Path), path.Ext(u.Path)); segment != "" && segment != "." && segment != "/" {
			name = segment
		}
	}

	return filepath.Join(s.cfg.Dir, safeName(name)+"-"+hex.EncodeToString(sum[:4]))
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
