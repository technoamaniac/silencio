package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUserSessionManagerCookies(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m, _ := newSessions(t, &clock)
	session := &UserSession{AccessToken: "abc", AccessExpires: clock.Add(AccessTokenLife), RefreshToken: "def", Expires: clock.Add(UserSessionLife)}

	w := httptest.NewRecorder()
	m.SetCookies(w, session)

	cookies := w.Result().Cookies()
	if len(cookies) != 2 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("SetCookies sent %d cookies, want the access and refresh cookies, not cached", len(cookies))
	}

	for i, want := range []struct {
		name, value string
		maxAge      time.Duration
	}{{"__Host-silencio_session", "abc", AccessTokenLife}, {"__Host-silencio_refresh", "def", UserSessionLife}} {
		c := cookies[i]
		if c.Name != want.name || c.Value != want.value || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge != int(want.maxAge.Seconds()) {
			t.Errorf("cookie %d = %+v, want %s lasting %v, a __Host- cookie that is HttpOnly, Secure, SameSite=Strict, Path=/ and has no Domain", i, c, want.name, want.maxAge)
		}
	}

	req := httptest.NewRequest("GET", "/", nil)
	if m.GetAccessToken(req) != "" || m.GetRefreshToken(req) != "" {
		t.Errorf("tokens without cookies = %q, %q, want both empty", m.GetAccessToken(req), m.GetRefreshToken(req))
	}

	for _, c := range cookies {
		req.AddCookie(c)
	}

	if m.GetAccessToken(req) != "abc" || m.GetRefreshToken(req) != "def" {
		t.Errorf("tokens = %q, %q, want abc and def", m.GetAccessToken(req), m.GetRefreshToken(req))
	}

	cleared := httptest.NewRecorder()
	m.ClearCookies(cleared)

	got := cleared.Result().Cookies()
	if len(got) != 2 || got[0].Name != cookies[0].Name || got[1].Name != cookies[1].Name || got[0].MaxAge >= 0 || got[1].MaxAge >= 0 || !got[0].Secure {
		t.Errorf("ClearCookies sent %+v, want both cookies, expired", got)
	}
}
