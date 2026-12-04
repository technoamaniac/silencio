package rulesets

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/rule"
	"github.com/technoamaniac/silencio/internal/ruleset"
)

// fakeLibrary holds one ruleset that covers example.com and its subdomains.
type fakeLibrary struct{}

func (fakeLibrary) Rulesets() []*ruleset.Ruleset {
	return []*ruleset.Ruleset{{Name: "Example", Rules: []rule.Rule{{}, {}}}, {Name: "Other", Rules: []rule.Rule{{}}}}
}

func (fakeLibrary) HostCount() int { return 4 }

func (fakeLibrary) Lookup(host string) []library.Match {
	if host == "example.com" || strings.HasSuffix(host, ".example.com") {
		return []library.Match{{List: "Example", Entry: "example.com"}}
	}

	return nil
}

func TestGetLoaded(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{})
	if _, err := svc.GetLoaded(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetLoaded without a caller = %v, want an unauthorized error", err)
	}

	if _, err := svc.GetLoaded(auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "someone"}))); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetLoaded as a user who is not the admin = %v, want an unauthorized error", err)
	}

	loaded, err := svc.GetLoaded(adminContext(t))
	if err != nil || len(loaded.Rulesets) != 2 || loaded.Rules != 3 || loaded.Hosts != 4 {
		t.Errorf("GetLoaded() = %+v, %v, want 2 rulesets, 3 rules and 4 hosts", loaded, err)
	}
}

func TestCheckHost(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{})
	tests := []struct {
		name      string
		input     string
		host      string
		intercept bool
	}{
		{"a subdomain", "api.example.com", "api.example.com", true},
		{"a pasted address", "https://Sub.Example.com/path?q=1", "sub.example.com", true},
		{"a trailing dot", "example.com.", "example.com", true},
		{"a domain not listed", "example.net", "example.net", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := svc.CheckHost(adminContext(t), tt.input)
			if err != nil || got.Host != tt.host || (len(got.Matches) > 0) != tt.intercept {
				t.Errorf("CheckHost(%q) = %+v, %v, want host %s intercepted %v", tt.input, got, err, tt.host, tt.intercept)
			}
		})
	}

	if _, err := svc.CheckHost(t.Context(), "example.com"); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("CheckHost without a caller = %v, want an unauthorized error", err)
	}

	for _, bad := range []string{"", "localhost", "example", ".com", "a..com", "exa mple.com", "10.0.0.1", "https://example"} {
		if _, err := svc.CheckHost(adminContext(t), bad); fault.KindOf(err) != fault.Invalid {
			t.Errorf("CheckHost(%q) = %v, want an invalid error, since it isn't a domain like example.com", bad, err)
		}
	}
}

// fakeRemote counts the checks asked for; busy makes Refresh find one already running.
type fakeRemote struct {
	updates int
	busy    bool
}

func (f *fakeRemote) Refresh(context.Context) bool {
	if f.busy {
		return false
	}

	f.updates++

	return true
}

func adminContext(t *testing.T) context.Context {
	t.Helper()

	return auth.WithCaller(t.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))
}

// newDB returns a database holding a remote ruleset that was downloaded and one that failed.
func newDB(t *testing.T) *db.Client {
	t.Helper()

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	remotes := []*models.RemoteRuleset{
		{URL: "https://example.org/broken.txt", Key: "broken-00000000", Error: "server answered 404 Not Found"},
		{URL: "https://lists.example.com/ads.txt", Key: "ads-1a2b3c4d", Bytes: 2048},
	}
	if _, err := conn.RemoteRulesets.Update(t.Context(), remotes); err != nil {
		t.Fatal(err)
	}

	return conn
}

func TestGetRemoteRulesets(t *testing.T) {
	svc := New(newDB(t), fakeLibrary{}, &fakeRemote{})

	if _, err := svc.GetRemoteRulesets(t.Context()); fault.KindOf(err) != fault.Unauthorized {
		t.Errorf("GetRemoteRulesets without a caller = %v, want an unauthorized error", err)
	}

	list, err := svc.GetRemoteRulesets(adminContext(t))
	if err != nil || len(list) != 2 || list[0].Error == "" || list[1].Bytes != 2048 {
		t.Errorf("GetRemoteRulesets() as admin = %+v, %v, want the failing one then the good one, by URL", list, err)
	}
}

func TestRefreshRemoteRulesets(t *testing.T) {
	source := &fakeRemote{}
	svc := New(newDB(t), fakeLibrary{}, source)

	if _, err := svc.RefreshRemoteRulesets(t.Context()); fault.KindOf(err) != fault.Unauthorized || source.updates != 0 {
		t.Errorf("RefreshRemoteRulesets without a caller = %v after %d checks, want an unauthorized error and none", err, source.updates)
	}

	if started, err := svc.RefreshRemoteRulesets(adminContext(t)); err != nil || !started || source.updates != 1 {
		t.Errorf("RefreshRemoteRulesets() as admin = %v, %v after %d checks, want a started check", started, err, source.updates)
	}

	source.busy = true
	if started, err := svc.RefreshRemoteRulesets(adminContext(t)); err != nil || started {
		t.Errorf("RefreshRemoteRulesets() while a check runs = %v, %v, want false", started, err)
	}
}
