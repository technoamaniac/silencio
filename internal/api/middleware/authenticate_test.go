package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/models"
)

// fakeTokens reads the token from the X-Token header.
type fakeTokens struct{}

func (fakeTokens) GetAccessToken(req *http.Request) string { return req.Header.Get("X-Token") }

// fakeAuthenticator knows the token "admin", fails on "broken" and refuses the rest.
type fakeAuthenticator struct{}

func (fakeAuthenticator) Authenticate(_ context.Context, token string) (auth.Caller, error) {
	switch token {
	case "admin":
		return auth.NewUserCaller(models.User{Username: "admin", Admin: true}), nil
	case "broken":
		return nil, errors.New("database is gone")
	}

	return nil, auth.ErrAdminRequired
}

func TestAuthenticate(t *testing.T) {
	var gotCaller auth.Caller
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotCaller, _ = auth.GetCaller(req.Context())
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name   string
		token  string
		status int
		caller bool
	}{
		{"a known token", "admin", http.StatusOK, true},
		{"no token", "", http.StatusOK, false},
		{"an unknown token", "other", http.StatusOK, false},
		{"a failed check", "broken", http.StatusInternalServerError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCaller = nil
			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("X-Token", tt.token)

			w := httptest.NewRecorder()
			Authenticate(fakeAuthenticator{}, fakeTokens{}, slog.New(slog.DiscardHandler), next).ServeHTTP(w, req)

			if w.Code != tt.status || (gotCaller != nil) != tt.caller {
				t.Errorf("request with %s = %d with caller %v, want %d, caller %v: it refuses nobody but a failed check", tt.name, w.Code, gotCaller, tt.status, tt.caller)
			}
		})
	}
}
