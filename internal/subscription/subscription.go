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

// Subscriber downloads each URL into Dir; only Run and Update change files, and they must not run at the same time.
type Subscriber struct {
	cfg Config
}

// validators remember the server's answer so the next request can ask "has it changed?".
type validators struct {
	URL          string `json:"url"`
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
}

// New returns a Subscriber, failing if a URL isn't HTTPS, since a ruleset can make silencio decrypt hosts and must not be tampered with in transit.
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

	return &Subscriber{cfg: cfg}, nil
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
func (s *Subscriber) Update(ctx context.Context) {
	changed := false
	for _, raw := range s.cfg.URLs {
		updated, err := s.fetch(ctx, raw)
		if err != nil {
			s.cfg.Log.Warn("could not update ruleset subscription", "url", raw, "err", err)

			continue
		}

		changed = changed || updated
	}

	if changed && s.cfg.OnChange != nil {
		s.cfg.OnChange()
	}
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

	s.cfg.Log.Info("updated ruleset subscription", "url", raw, "bytes", len(body))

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

// safeName keeps letters, digits, dots, dashes and underscores, so a URL can't pick a path outside Dir.
func safeName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '_'
	}, name)
}
