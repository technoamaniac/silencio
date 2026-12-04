package controllers

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	username = "admin"
	password = "Correct-Horse-9"
)

// newAuth returns the real password authenticator, session manager and token authenticator over a new database that holds the admin.
func newAuth(t *testing.T) (*auth.UserAuthenticator, auth.UserSessionManager, auth.Authenticator) {
	t.Helper()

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

	return auth.NewUserAuthenticator(conn), auth.NewUserSessionManager(conn), auth.NewAuthenticator(conn)
}

// serveSessions returns a mux with the controller's endpoints and a function that says whether the access token a request carries still works.
func serveSessions(t *testing.T) (*http.ServeMux, func(req *http.Request) bool) {
	t.Helper()

	passwords, sessions, authenticator := newAuth(t)
	mux := http.NewServeMux()
	NewSessions(passwords, sessions, nil, slog.New(slog.DiscardHandler)).Register(mux)

	return mux, func(req *http.Request) bool {
		_, err := authenticator.Authenticate(t.Context(), sessions.GetAccessToken(req))

		return err == nil
	}
}

// serve returns just the mux of serveSessions.
func serve(t *testing.T) *http.ServeMux {
	t.Helper()

	mux, _ := serveSessions(t)

	return mux
}

func TestSessionsSignIn(t *testing.T) {
	tests := []struct {
		name, body string
		want       int
		cookies    int
	}{
		{"right", `{"username":"admin","password":"Correct-Horse-9"}`, http.StatusNoContent, 2},
		{"wrong password", `{"username":"admin","password":"wrong"}`, http.StatusUnauthorized, 0},
		{"wrong username", `{"username":"sam","password":"Correct-Horse-9"}`, http.StatusUnauthorized, 0},
		{"not json", `password`, http.StatusBadRequest, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			serve(t).ServeHTTP(w, httptest.NewRequest("POST", "/api/session", strings.NewReader(tt.body)))

			if cookies := w.Result().Cookies(); w.Code != tt.want || len(cookies) != tt.cookies {
				t.Errorf("POST /api/session %s = %d with %d cookies, want %d with %d", tt.body, w.Code, len(cookies), tt.want, tt.cookies)
			}
		})
	}
}

func TestSessionsSignInIsRateLimited(t *testing.T) {
	mux := serve(t)
	// Passwords longer than any allowed are refused without hashing, so the guesses are quick and the limit's slow refill earns nothing back during the test.
	guess := fmt.Sprintf(`{"username":"admin","password":%q}`, strings.Repeat("x", models.MaxPassword+1))
	for range auth.FailureLimit {
		mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/session", strings.NewReader(guess)))
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"username":"admin","password":"Correct-Horse-9"}`)))

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("sign in after %d wrong guesses = %d, want 429", auth.FailureLimit, w.Code)
	}
}

// signedIn signs the admin in through mux and returns the cookies it was given.
func signedIn(t *testing.T, mux *http.ServeMux) []*http.Cookie {
	t.Helper()

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/session", strings.NewReader(`{"username":"admin","password":"Correct-Horse-9"}`)))

	if cookies := w.Result().Cookies(); w.Code == http.StatusNoContent && len(cookies) == 2 {
		return cookies
	}

	t.Fatalf("sign in = %d, want 204 and two cookies", w.Code)

	return nil
}

// withCookies returns a request to method path that carries cookies.
func withCookies(method, path string, cookies []*http.Cookie) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}

	return req
}

func TestSessionsRefresh(t *testing.T) {
	mux := serve(t)
	old := signedIn(t, mux)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, withCookies("POST", "/api/session/refresh", old))

	renewed := w.Result().Cookies()
	if w.Code != http.StatusNoContent || len(renewed) != 2 || renewed[0].Value == old[0].Value || renewed[1].Value == old[1].Value {
		t.Fatalf("POST /api/session/refresh = %d with %+v, want 204 and two new tokens", w.Code, renewed)
	}

	// The old refresh token is now spent: using it again ends the sign-in and clears the cookies.
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, withCookies("POST", "/api/session/refresh", old))

	if cleared := w.Result().Cookies(); w.Code != http.StatusUnauthorized || len(cleared) != 2 || cleared[0].MaxAge >= 0 {
		t.Errorf("POST /api/session/refresh with a spent token = %d with %+v, want 401 and both cookies cleared", w.Code, cleared)
	}

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, withCookies("POST", "/api/session/refresh", nil))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("POST /api/session/refresh with no cookies = %d, want 401", w.Code)
	}
}

func TestSessionsSignOut(t *testing.T) {
	mux, works := serveSessions(t)
	cookies := signedIn(t, mux)

	out := httptest.NewRecorder()
	mux.ServeHTTP(out, withCookies("DELETE", "/api/session", cookies))

	if cleared := out.Result().Cookies(); out.Code != http.StatusNoContent || len(cleared) != 2 || cleared[0].MaxAge >= 0 || cleared[1].MaxAge >= 0 {
		t.Fatalf("DELETE /api/session = %d with cookies %v, want 204 and both cookies cleared", out.Code, cleared)
	}

	if works(withCookies("GET", "/", cookies)) {
		t.Error("access token after signing out still works, want the session ended")
	}

	again := httptest.NewRecorder()
	mux.ServeHTTP(again, withCookies("POST", "/api/session/refresh", cookies))

	if again.Code != http.StatusUnauthorized {
		t.Errorf("refresh after signing out = %d, want 401", again.Code)
	}
}
