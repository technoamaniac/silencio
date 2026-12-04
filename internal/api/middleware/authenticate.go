// Package middleware wraps the API's handlers with what every request needs, such as limiting each client and finding out who is calling.
package middleware

import (
	"log/slog"
	"net/http"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/fault"
)

// TokenReader finds the token a request carries.
type TokenReader interface {
	GetAccessToken(req *http.Request) string
}

// Authenticate passes each request on carrying its caller, if the token it carries is one the authenticator knows; it refuses nobody, since what a caller may do is for the services to decide.
func Authenticate(authenticator auth.Authenticator, tokens TokenReader, log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		token := tokens.GetAccessToken(req)
		if token == "" {
			next.ServeHTTP(w, req)

			return
		}

		caller, err := authenticator.Authenticate(req.Context(), token)
		if fault.KindOf(err) == fault.Unauthorized {
			next.ServeHTTP(w, req)

			return
		}

		if err != nil {
			log.Error("could not check the session", "path", req.URL.Path, "err", err)
			http.Error(w, "could not check the session", http.StatusInternalServerError)

			return
		}

		next.ServeHTTP(w, req.WithContext(auth.WithCaller(req.Context(), caller)))
	})
}
