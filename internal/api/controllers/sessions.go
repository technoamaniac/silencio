package controllers

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limits"
)

// Sessions is the sign-in controller: it starts, refreshes and ends sessions.
type Sessions struct {
	passwords *auth.UserAuthenticator
	sessions  auth.UserSessionManager
	proxies   iprange.Set // Reverse proxies whose X-Forwarded-For is believed when limiting wrong guesses per visitor.
	log       *slog.Logger
}

// NewSessions returns the Sessions controller that checks passwords with passwords and keeps sessions with sessions.
func NewSessions(passwords *auth.UserAuthenticator, sessions auth.UserSessionManager, proxies iprange.Set, log *slog.Logger) *Sessions {
	return &Sessions{passwords: passwords, sessions: sessions, proxies: proxies, log: log}
}

// Register adds the sign-in endpoints to mux.
func (c *Sessions) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/session", c.signIn)
	mux.HandleFunc("POST /api/session/refresh", c.refresh)
	mux.HandleFunc("DELETE /api/session", c.signOut)
}

// signIn starts a session when the body's username and password are right and sends its tokens as cookies.
func (c *Sessions) signIn(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, limits.APIRequestBody)).Decode(&body); err != nil {
		http.Error(w, "send {\"username\": ..., \"password\": ...}", http.StatusBadRequest)

		return
	}

	addr := c.proxies.ClientAddr(req)
	caller, err := c.passwords.Authenticate(req.Context(), &auth.AuthenticateInput{Username: body.Username, Password: body.Password, Client: addr})
	if err != nil {
		if fault.KindOf(err) == fault.Unauthorized {
			c.log.Warn("wrong username or password", "client", addr)
		}

		fail(w, req, c.log, err, "could not check the password")

		return
	}

	session, err := c.sessions.CreateSession(req.Context(), caller)
	if err != nil {
		fail(w, req, c.log, err, "could not start a session")

		return
	}

	c.sessions.SetCookies(w, session)
	w.WriteHeader(http.StatusNoContent)
}

// refresh swaps the refresh token cookie for new tokens; when it can't, it clears the cookies so the page asks for the password.
func (c *Sessions) refresh(w http.ResponseWriter, req *http.Request) {
	session, err := c.sessions.RefreshSession(req.Context(), c.sessions.GetRefreshToken(req))
	if err != nil {
		if fault.KindOf(err) == fault.Unauthorized {
			c.sessions.ClearCookies(w)
		}

		fail(w, req, c.log, err, "could not refresh the session")

		return
	}

	c.sessions.SetCookies(w, session)
	w.WriteHeader(http.StatusNoContent)
}

// signOut ends the session the request belongs to.
func (c *Sessions) signOut(w http.ResponseWriter, req *http.Request) {
	if err := c.sessions.InvalidateSession(req.Context(), c.sessions.GetAccessToken(req), c.sessions.GetRefreshToken(req)); err != nil {
		fail(w, req, c.log, err, "could not end the session")

		return
	}

	c.sessions.ClearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}
