package api

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/api/middleware"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/library"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/models"
	"github.com/technoamaniac/silencio/internal/services"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/services/rulesets"
)

const (
	username = "admin"
	password = "Correct-Horse-9"
)

// fakeServices answers every call with nothing, but only to the admin, as the real services do.
type fakeServices struct{}

// requireAdmin returns an error unless ctx carries the admin.
func requireAdmin(ctx context.Context) error {
	caller, err := auth.GetCaller(ctx)
	if err != nil {
		return err
	}

	if !caller.IsAdmin() {
		return auth.ErrAdminRequired
	}

	return nil
}

func (fakeServices) GetDevices(ctx context.Context) ([]*models.Device, error) {
	return nil, requireAdmin(ctx)
}

func (fakeServices) Delete(ctx context.Context, _ netip.Addr) error { return requireAdmin(ctx) }

func (fakeServices) GetDeviceActivity(ctx context.Context, _ *metrics.DeviceActivityInput) ([]*metrics.DeviceActivity, error) {
	return nil, requireAdmin(ctx)
}

func (fakeServices) GetSnapshot(ctx context.Context, input *metrics.SnapshotInput) (*metrics.Snapshot, error) {
	return &metrics.Snapshot{Range: input.Range}, requireAdmin(ctx)
}

func (fakeServices) GetLoaded(ctx context.Context) (*rulesets.Loaded, error) {
	return &rulesets.Loaded{}, requireAdmin(ctx)
}

func (fakeServices) GetStaleRules(ctx context.Context) ([]*rulesets.StaleRule, error) {
	return nil, requireAdmin(ctx)
}

func (fakeServices) GetReloadStatus(ctx context.Context) (*library.Status, error) {
	return &library.Status{}, requireAdmin(ctx)
}

func (fakeServices) CheckHost(ctx context.Context, host string) (*rulesets.Check, error) {
	return &rulesets.Check{Host: host}, requireAdmin(ctx)
}

func (fakeServices) GetRemoteRulesets(ctx context.Context) ([]*models.RemoteRuleset, error) {
	return nil, requireAdmin(ctx)
}

func (fakeServices) RefreshRulesets(ctx context.Context) (bool, error) {
	return true, requireAdmin(ctx)
}

func (fakeServices) Subscribe(ctx context.Context, _ int64) (*activity.Subscription, error) {
	if err := requireAdmin(ctx); err != nil {
		return nil, err
	}

	return activity.New(nil).Subscribe(ctx, 0), nil
}

// newAPI returns an API over real sessions, with the admin saved, and services that answer nothing.
func newAPI(t *testing.T) *API {
	t.Helper()

	return newLimitedAPI(t, nil)
}

// newLimitedAPI is newAPI with limiter, which may be nil, deciding how fast a client may make requests.
func newLimitedAPI(t *testing.T, limiter middleware.Limiter) *API {
	t.Helper()

	ca, err := certauthority.LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	conn, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	admin := &models.User{ID: uuid.NewString(), Username: username, Admin: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}

	if _, err := conn.Users.Update(t.Context(), admin); err != nil {
		t.Fatal(err)
	}

	var fake fakeServices

	return New(&Config{
		Version: "1.2.3", IP: netip.MustParseAddr("192.168.1.2"), Root: ca.Root(), CheckHost: "check.silencio.internal",
		Passwords: auth.NewUserAuthenticator(conn), UserSessions: auth.NewUserSessionManager(conn), Authenticator: auth.NewAuthenticator(conn), Limiter: limiter, Services: &services.Catalog{Devices: fake, LiveFeed: fake, Metrics: fake, Rulesets: fake}, Log: slog.New(slog.DiscardHandler),
	})
}

// request sends method and path to a with cookies, which may be nil.
func request(a *API, method, path, body string, cookies []*http.Cookie) *http.Response {
	req := httptest.NewRequest(method, "http://192.168.1.2"+path, strings.NewReader(body))
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	return w.Result()
}

// streamRequest is request for an endpoint that streams, over a real connection the client closes once the headers arrive.
func streamRequest(t *testing.T, a *API, path string, cookies []*http.Cookie) *http.Response {
	t.Helper()

	server := httptest.NewServer(a)
	t.Cleanup(server.Close)

	req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+path, nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}

	resp.Body.Close()

	return resp
}

func TestAPIServicesRefuseVisitors(t *testing.T) {
	a := newAPI(t)
	signIn := request(a, "POST", "/api/session", `{"username":"`+username+`","password":"`+password+`"}`, nil)
	if signIn.StatusCode != http.StatusNoContent || len(signIn.Cookies()) != 2 {
		t.Fatalf("sign in = %d with %d cookies, want 204 and the access and refresh cookies", signIn.StatusCode, len(signIn.Cookies()))
	}

	cookies := signIn.Cookies()
	tests := []struct {
		method, path string
		stream       bool // Answered with a stream that lasts as long as the client stays.
	}{
		{"GET", "/api/metrics", false}, {"GET", "/api/rulesets", false}, {"GET", "/api/check?host=example.com", false}, {"GET", "/api/devices", false},
		{"DELETE", "/api/devices/192.168.1.20", false}, {"GET", "/api/remote-rulesets", false}, {"POST", "/api/rulesets/refresh", false}, {"GET", "/api/rulesets/status", false}, {"GET", "/api/events", true},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			if resp := request(a, tt.method, tt.path, "", nil); resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s %s without signing in = %d, want 401", tt.method, tt.path, resp.StatusCode)
			}

			var resp *http.Response
			if tt.stream {
				resp = streamRequest(t, a, tt.path, cookies)
			} else {
				resp = request(a, tt.method, tt.path, "", cookies)
			}

			if resp.StatusCode >= http.StatusBadRequest {
				t.Errorf("%s %s signed in = %d, want success", tt.method, tt.path, resp.StatusCode)
			}
		})
	}

	request(a, "DELETE", "/api/session", "", cookies)

	if resp := request(a, "GET", "/api/devices", "", cookies); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/devices after signing out = %d, want 401", resp.StatusCode)
	}
}

func TestAPIStatusIsOpen(t *testing.T) {
	if resp := request(newAPI(t), "GET", "/api/status", "", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/status without signing in = %d, want 200", resp.StatusCode)
	}
}

func TestAPIRefusesRequestsOutsideItsRoutes(t *testing.T) {
	a := newAPI(t)
	for method, path := range map[string]string{"GET": "/api/nothing", "PUT": "/api/devices"} {
		if resp := request(a, method, path, "", nil); resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 404 or 405", method, path, resp.StatusCode)
		}
	}
}

func TestAPILimitsEachClient(t *testing.T) {
	a := newLimitedAPI(t, limiter.New(&limiter.Config{Rate: 0.001, Burst: 2})) // Two requests in a burst.
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests} {
		if resp := request(a, "GET", "/api/status", "", nil); resp.StatusCode != want {
			t.Errorf("GET /api/status %d = %d, want %d", i+1, resp.StatusCode, want)
		}
	}
}
