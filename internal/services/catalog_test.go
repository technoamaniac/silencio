package services

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

type fakeCounts struct{}

func (fakeCounts) Flush(context.Context) error { return nil }

type fakeLibrary struct{}

func (fakeLibrary) Rulesets() []*ruleset.Ruleset  { return nil }
func (fakeLibrary) HostCount() int                { return 0 }
func (fakeLibrary) Lookup(string) []library.Match { return nil }
func (fakeLibrary) Status() library.Status        { return library.Status{} }

type fakeRemote struct{}

func (fakeRemote) Refresh(context.Context) bool { return false }

func TestNewBuildsEveryService(t *testing.T) {
	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	catalog := New(&Config{DB: conn, Counts: fakeCounts{}, Library: fakeLibrary{}, Refresher: fakeRemote{}, Activity: activity.New(nil)})
	if catalog.Devices == nil || catalog.LiveFeed == nil || catalog.Metrics == nil || catalog.Rulesets == nil {
		t.Errorf("New() = %+v, want every service built", catalog)
	}
}
