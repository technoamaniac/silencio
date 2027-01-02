package services

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

type fakeCounts struct{}

func (fakeCounts) Flush(context.Context) error { return nil }

type fakeLibrary struct{}

func (fakeLibrary) Rulesets() []*ruleset.Ruleset                    { return nil }
func (fakeLibrary) HostCount() int                                  { return 0 }
func (fakeLibrary) Lookup(string) []library.Match                   { return nil }
func (fakeLibrary) BlocksHost(string, netip.Addr) (rule.Rule, bool) { return rule.Rule{}, false }
func (fakeLibrary) RedirectsHost(string, netip.Addr) []rule.Rule    { return nil }
func (fakeLibrary) Status() library.Status                          { return library.Status{} }

type fakeRemote struct{}

func (fakeRemote) Refresh() {}

func (fakeRemote) IsRefreshing() bool { return false }

type fakeBypasser struct{}

func (fakeBypasser) GetBypasses() []*models.Bypass { return nil }
func (fakeBypasser) SetBypass(context.Context, netip.Addr, time.Duration) (*models.Bypass, error) {
	return nil, nil
}
func (fakeBypasser) EndBypass(context.Context, netip.Addr) error { return nil }

func TestNewBuildsEveryService(t *testing.T) {
	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	catalog := New(&Config{DB: conn, Counts: fakeCounts{}, Library: fakeLibrary{}, Refresher: fakeRemote{}, Activity: activity.New(nil), Bypasser: fakeBypasser{}})
	if catalog.Devices == nil || catalog.LiveFeed == nil || catalog.Metrics == nil || catalog.Rulesets == nil || catalog.Bypasses == nil {
		t.Errorf("New() = %+v, want every service built", catalog)
	}
}
