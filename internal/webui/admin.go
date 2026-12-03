package webui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	sessionCookie  = "silencio_session"
	sessionLife    = 30 * 24 * time.Hour
	failureLimit   = 10
	failureWindow  = time.Minute
	maxBodyBytes   = 4 << 10
	maxSessionKept = 1000
)

// sessions are the admin's sign-ins, held in memory so a restart signs everyone out.
type sessions struct {
	password [sha256.Size]byte
	enabled  bool

	mu       sync.Mutex
	tokens   map[string]time.Time // Token to expiry.
	failures map[netip.Addr][]time.Time
}

func newSessions(password string) *sessions {
	return &sessions{
		password: sha256.Sum256([]byte(password)),
		enabled:  password != "",
		tokens:   map[string]time.Time{},
		failures: map[netip.Addr][]time.Time{},
	}
}

// signedIn reports whether req carries a live admin session; it is never true while no password is set.
func (s *sessions) signedIn(req *http.Request) bool {
	cookie, err := req.Cookie(sessionCookie)
	if !s.enabled || err != nil {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	expires, ok := s.tokens[cookie.Value]
	if ok && time.Now().After(expires) {
		delete(s.tokens, cookie.Value)

		return false
	}

	return ok
}

// requireAdmin answers 401 unless the request is from a signed-in admin, who is the user the one shared password signs in as.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if !s.sessions.signedIn(req) {
			http.Error(w, "admin sign-in required", http.StatusUnauthorized)

			return
		}

		next(w, req.WithContext(auth.WithCaller(req.Context(), auth.NewUserCaller(models.User{Username: "admin", Admin: true}))))
	}
}

// signIn starts a session when the body's password is right; too many wrong guesses from one address are refused for a minute.
func (s *Server) signIn(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxBodyBytes)).Decode(&body); err != nil {
		http.Error(w, "send {\"password\": ...}", http.StatusBadRequest)

		return
	}

	client := s.clientAddr(req)
	sess := s.sessions

	sess.mu.Lock()
	now := time.Now()
	if len(sess.failures) >= maxSessionKept {
		for addr, times := range sess.failures {
			if now.Sub(times[len(times)-1]) >= failureWindow {
				delete(sess.failures, addr)
			}
		}
	}

	recent := sess.failures[client][:0]
	for _, at := range sess.failures[client] {
		if now.Sub(at) < failureWindow {
			recent = append(recent, at)
		}
	}

	limited := len(recent) >= failureLimit
	if !limited {
		recent = append(recent, now) // Counted before checking, so concurrent guesses can't slip past the limit; a right password clears it.
	}

	sess.failures[client] = recent
	sess.mu.Unlock()

	if limited {
		http.Error(w, "too many wrong passwords, wait a minute", http.StatusTooManyRequests)

		return
	}

	given := sha256.Sum256([]byte(body.Password))
	if !sess.enabled || subtle.ConstantTimeCompare(given[:], sess.password[:]) != 1 {
		s.cfg.Log.Warn("wrong admin password", "client", client)
		http.Error(w, "wrong password", http.StatusUnauthorized)

		return
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		http.Error(w, "could not start a session", http.StatusInternalServerError)

		return
	}

	token := base64.RawURLEncoding.EncodeToString(raw)
	sess.mu.Lock()
	if len(sess.tokens) >= maxSessionKept {
		for old, expires := range sess.tokens {
			if now.After(expires) {
				delete(sess.tokens, old)
			}
		}
	}

	sess.tokens[token] = now.Add(sessionLife)
	delete(sess.failures, client)
	sess.mu.Unlock()

	// Secure and SameSite=Strict keep the cookie off plain HTTP and away from other sites.
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: int(sessionLife.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// signOut ends the session the request belongs to.
func (s *Server) signOut(w http.ResponseWriter, req *http.Request) {
	if cookie, err := req.Cookie(sessionCookie); err == nil {
		s.sessions.mu.Lock()
		delete(s.sessions.tokens, cookie.Value)
		s.sessions.mu.Unlock()
	}

	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// clientAddr returns the address of whoever made req, reading X-Forwarded-For only when the connection comes from a configured proxy.
func (s *Server) clientAddr(req *http.Request) netip.Addr {
	host, _, _ := net.SplitHostPort(req.RemoteAddr)
	client, _ := netip.ParseAddr(host)
	client = client.Unmap()

	// Walk the chain from the nearest hop; the first address that is not a trusted proxy is the client.
	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && s.cfg.Proxies.Contains(client); i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}

		client = hop.Unmap()
	}

	return client
}
