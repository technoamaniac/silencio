package reloader

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fakeLibrary counts reloads of each kind; changed makes ReloadIfChanged try, and err fails every reload.
type fakeLibrary struct {
	mu       sync.Mutex
	reloads  int
	checks   int
	changed  bool
	err      error
	reloaded chan struct{} // Receives after every reload or check, if set.
}

func (l *fakeLibrary) Reload() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.reloads++
	l.signal()

	return l.err
}

func (l *fakeLibrary) ReloadIfChanged() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.checks++
	l.signal()
	if !l.changed {
		return false, nil
	}

	return true, l.err
}

func (*fakeLibrary) HostCount() int { return 2 }

func (l *fakeLibrary) signal() {
	if l.reloaded != nil {
		select {
		case l.reloaded <- struct{}{}:
		default:
		}
	}
}

// fakeDownloader counts downloads; busy makes Refresh find one already running.
type fakeDownloader struct {
	downloads int
	busy      bool
}

func (d *fakeDownloader) Refresh(context.Context) bool {
	if d.busy {
		return false
	}

	d.downloads++

	return true
}

func TestRefresh(t *testing.T) {
	for _, tt := range []struct {
		name          string
		lib           *fakeLibrary
		busy          bool
		wantStarted   bool
		wantDownloads int
		wantLog       string
	}{
		{"unchanged", &fakeLibrary{}, false, true, 1, ""},
		{"changed", &fakeLibrary{changed: true}, false, true, 1, "reloaded changed rulesets"},
		{"broken", &fakeLibrary{changed: true, err: errors.New("line 3: broken")}, false, true, 1, "could not reload changed rulesets"},
		{"download already running", &fakeLibrary{changed: true}, true, false, 0, "reloaded changed rulesets"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logged bytes.Buffer
			downloader := &fakeDownloader{busy: tt.busy}
			r := New(&Config{Library: tt.lib, Downloader: downloader, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(&logged, nil))})

			// A download already running still lets the local files reload.
			started := r.Refresh(t.Context())
			if started != tt.wantStarted || downloader.downloads != tt.wantDownloads || tt.lib.checks != 1 {
				t.Errorf("Refresh() = %v after %d downloads and %d checks, want %v after %d and 1", started, downloader.downloads, tt.lib.checks, tt.wantStarted, tt.wantDownloads)
			}

			if !strings.Contains(logged.String(), tt.wantLog) || (tt.wantLog == "" && logged.Len() > 0) {
				t.Errorf("Refresh() logged %q, want %q", logged.String(), tt.wantLog)
			}
		})
	}
}

func TestRun(t *testing.T) {
	for _, tt := range []struct {
		name          string
		interval      time.Duration
		hangup        bool
		wantReloads   int
		wantChecks    int // At least; the download at the start makes one.
		wantDownloads int
	}{
		{"downloads at the start, then checks the files", time.Hour, false, 0, 1, 1},
		{"checks the files every interval", time.Millisecond, false, 0, 3, 1},
		{"reloads on SIGHUP", time.Hour, true, 1, 0, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lib := &fakeLibrary{reloaded: make(chan struct{}, 1)}
			downloader := &fakeDownloader{}
			r := New(&Config{Library: lib, Downloader: downloader, Interval: tt.interval, DownloadInterval: time.Hour, Log: slog.New(slog.DiscardHandler)})

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				r.Run(ctx)
				close(done)
			}()

			enough := func() bool {
				lib.mu.Lock()
				defer lib.mu.Unlock()

				return lib.reloads >= tt.wantReloads && lib.checks >= tt.wantChecks
			}
			if tt.hangup {
				// The test asks for SIGHUP too, and never stops, so a signal sent before Run asks for it or arriving after Run stops can't end the process.
				signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP)

				for !enough() {
					if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
						t.Fatal(err)
					}

					select {
					case <-lib.reloaded:
					case <-time.After(10 * time.Millisecond):
					}
				}
			} else {
				for !enough() {
					<-lib.reloaded
				}
			}

			cancel()
			<-done

			if downloader.downloads != tt.wantDownloads || (tt.wantReloads == 0 && lib.reloads != 0) {
				t.Errorf("Run() made %d reloads, %d checks and %d downloads, want %d reloads, at least %d checks and %d downloads", lib.reloads, lib.checks, downloader.downloads, tt.wantReloads, tt.wantChecks, tt.wantDownloads)
			}
		})
	}
}
