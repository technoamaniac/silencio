package middleware

import (
	"net/http"
	"net/netip"

	"github.com/technoamaniac/silencio/internal/iprange"
)

// Limiter says whether a client may make another request now.
type Limiter interface {
	Allow(client netip.Addr) bool
}

// Limit answers 429 to a client over its limit and passes every other request on, or all of them when there is no limiter; proxies are the reverse proxies whose X-Forwarded-For names the real client.
func Limit(limiter Limiter, proxies iprange.Set, next http.Handler) http.Handler {
	if limiter == nil {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !limiter.Allow(proxies.ClientAddr(req)) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests: slow down", http.StatusTooManyRequests)

			return
		}

		next.ServeHTTP(w, req)
	})
}
