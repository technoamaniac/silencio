// Package reloader reloads the rulesets when their files change, on SIGHUP, and after each download of the remote ones.
package reloader

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Config holds what a Reloader needs.
type Config struct {
	Library          Library
	Downloader       Downloader
	Interval         time.Duration // How often the files are checked for changes.
	DownloadInterval time.Duration // How often the remote rulesets are downloaded.
	Log              *slog.Logger
}

// Library is the loaded rulesets, which load again from their files.
type Library interface {
	Reload() error
	ReloadIfChanged() (bool, error)
	HostCount() int
}

// Downloader downloads the remote rulesets into files the library loads.
type Downloader interface {
	Refresh(ctx context.Context)
}

// Reloader keeps the loaded rulesets in step with their files; it is safe for concurrent use, as the library serialises reloads.
type Reloader struct {
	cfg   *Config
	wake  chan struct{} // Wakes the download loop for a refresh asked for, holding at most one.
	asked atomic.Int64  // Refreshes asked for.
	done  atomic.Int64  // Refreshes asked for that a finished download covered.
}

// New returns a Reloader for cfg.
func New(cfg *Config) *Reloader {
	return &Reloader{cfg: cfg, wake: make(chan struct{}, 1)}
}

// Run downloads the remote rulesets now and every DownloadInterval, and reloads the rulesets after each download, on SIGHUP, and when their files change, checked every Interval as CoreDNS's reload plugin checks its Corefile, until ctx is cancelled.
func (r *Reloader) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { r.download(ctx) })
	r.watch(ctx)
	wg.Wait()
}

// Refresh asks Run to download the remote rulesets now, then reload the files that changed, without waiting; asks made while one waits share its download.
func (r *Reloader) Refresh() {
	r.asked.Add(1)
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// IsRefreshing reports whether a refresh asked for hasn't finished yet.
func (r *Reloader) IsRefreshing() bool {
	return r.done.Load() < r.asked.Load()
}

// download refreshes the remote rulesets now, every DownloadInterval and when asked, until ctx is cancelled, then reloads the files that changed, so a download loads as soon as it is saved.
func (r *Reloader) download(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.DownloadInterval)
	defer ticker.Stop()

	for {
		asked := r.asked.Load()
		r.cfg.Downloader.Refresh(ctx)
		r.reloadIfChanged()
		r.done.Store(asked)

		select {
		case <-ticker.C:
		case <-r.wake:
		case <-ctx.Done():
			return
		}
	}
}

// watch reloads the rulesets on SIGHUP and when their files change, until ctx is cancelled.
func (r *Reloader) watch(ctx context.Context) {
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, syscall.SIGHUP)
	defer signal.Stop(hangups)

	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-hangups:
			r.reload()
		case <-ticker.C:
			r.reloadIfChanged()
		case <-ctx.Done():
			return
		}
	}
}

// reload loads the rulesets again, keeping the current ones if the new ones are invalid.
func (r *Reloader) reload() {
	if err := r.cfg.Library.Reload(); err != nil {
		r.cfg.Log.Error("could not reload rulesets, keeping the previous ones", "err", err)

		return
	}

	r.cfg.Log.Info("reloaded rulesets", "hosts", r.cfg.Library.HostCount())
}

// reloadIfChanged loads the rulesets again if their files changed, keeping the current ones if the new ones are invalid.
func (r *Reloader) reloadIfChanged() {
	tried, err := r.cfg.Library.ReloadIfChanged()
	switch {
	case err != nil:
		r.cfg.Log.Error("could not reload changed rulesets, keeping the previous ones", "err", err)
	case tried:
		r.cfg.Log.Info("reloaded changed rulesets", "hosts", r.cfg.Library.HostCount())
	}
}
