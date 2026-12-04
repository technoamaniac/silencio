package auth

import (
	"net/http"
)

// The __Host- prefix makes browsers accept a cookie only if it is Secure, has Path=/ and no Domain, so no other site or subdomain can plant one.
const (
	accessCookie  = "__Host-silencio_session"
	refreshCookie = "__Host-silencio_refresh"
)

// SetCookies sends the tokens with Secure and SameSite=Strict, which keep them off plain HTTP and away from other sites, and HttpOnly, which keeps scripts from reading them.
func (m *userSessionManager) SetCookies(w http.ResponseWriter, session *UserSession) {
	now := m.now()
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, newCookie(accessCookie, session.AccessToken, int(session.AccessExpires.Sub(now).Seconds())))
	http.SetCookie(w, newCookie(refreshCookie, session.RefreshToken, int(session.Expires.Sub(now).Seconds())))
}

func (m *userSessionManager) ClearCookies(w http.ResponseWriter) {
	http.SetCookie(w, newCookie(accessCookie, "", -1))
	http.SetCookie(w, newCookie(refreshCookie, "", -1))
}

func (m *userSessionManager) GetAccessToken(req *http.Request) string {
	return cookieValue(req, accessCookie)
}

func (m *userSessionManager) GetRefreshToken(req *http.Request) string {
	return cookieValue(req, refreshCookie)
}

// newCookie returns a cookie with the attributes every one of ours has; a negative maxAge deletes it.
func newCookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

func cookieValue(req *http.Request, name string) string {
	cookie, err := req.Cookie(name)
	if err != nil {
		return ""
	}

	return cookie.Value
}
