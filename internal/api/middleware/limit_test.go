package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/technoamaniac/silencio/internal/iprange"
)

// fakeLimiter allows only the clients it lists, and remembers who was asked about.
type fakeLimiter struct {
	allowed map[netip.Addr]bool
	asked   []netip.Addr
}

func (f *fakeLimiter) Allow(client netip.Addr) bool {
	f.asked = append(f.asked, client)

	return f.allowed[client]
}

func TestLimit(t *testing.T) {
	proxy := iprange.Set{netip.MustParsePrefix("192.0.2.0/24")}
	tests := []struct {
		name      string
		remote    string
		forwarded string
		proxies   iprange.Set
		client    string // Who the limiter should be asked about.
		status    int
	}{
		{"a client within its limit", "10.0.0.2:5000", "", nil, "10.0.0.2", http.StatusOK},
		{"a client over its limit", "10.0.0.3:5000", "", nil, "10.0.0.3", http.StatusTooManyRequests},
		{"the visitor behind a trusted proxy", "192.0.2.1:5000", "10.0.0.2", proxy, "10.0.0.2", http.StatusOK},
		{"a forwarded address nobody trusts", "10.0.0.3:5000", "10.0.0.2", nil, "10.0.0.3", http.StatusTooManyRequests},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limiter := &fakeLimiter{allowed: map[netip.Addr]bool{netip.MustParseAddr("10.0.0.2"): true}}
			handler := Limit(limiter, tt.proxies, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

			req := httptest.NewRequest("GET", "/api/status", nil)
			req.RemoteAddr = tt.remote
			if tt.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tt.forwarded)
			}

			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != tt.status || len(limiter.asked) != 1 || limiter.asked[0].String() != tt.client {
				t.Errorf("request = %d after asking about %v, want %d after asking about %s", w.Code, limiter.asked, tt.status, tt.client)
			}

			if retry := w.Header().Get("Retry-After"); (tt.status == http.StatusTooManyRequests) != (retry != "") {
				t.Errorf("Retry-After = %q with status %d", retry, w.Code)
			}
		})
	}
}
