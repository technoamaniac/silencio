package reloader

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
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

// fakeDownloader counts downloads; with gate set, each waits for a receive from it to finish.
type fakeDownloader struct {
	downloads int
	gate      chan struct{}
}

func (d *fakeDownloader) Refresh(context.Context) {
	d.downloads++
	if d.gate != nil {
		<-d.gate
	}
}

func TestRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logged bytes.Buffer
		lib := &fakeLibrary{changed: true}
		downloader := &fakeDownloader{gate: make(chan struct{})}
		r := New(&Config{Library: lib, Downloader: downloader, Interval: time.Hour, DownloadInterval: time.Hour, Log: slog.New(slog.NewTextHandler(&logged, nil))})

		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() { r.download(ctx) })

		// Two asks while the download at the start runs share one more download.
		synctest.Wait()
		r.Refresh()
		r.Refresh()
		downloader.gate <- struct{}{}
		synctest.Wait()
		if !r.IsRefreshing() {
			t.Error("IsRefreshing() during the download asked for = false, want true")
		}

		downloader.gate <- struct{}{}
		synctest.Wait()
		if r.IsRefreshing() || downloader.downloads != 2 || lib.checks != 2 {
			t.Errorf("after the download asked for: IsRefreshing() = %v, %d downloads and %d checks, want false, 2 and 2", r.IsRefreshing(), downloader.downloads, lib.checks)
		}

		if !strings.Contains(logged.String(), "reloaded changed rulesets") {
			t.Errorf("Refresh() logged %q, want the changed rulesets reloaded", logged.String())
		}

		cancel()
		wg.Wait()
	})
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
