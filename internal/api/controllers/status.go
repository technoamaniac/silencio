package controllers

import (
	"crypto/x509"
	"net/http"
	"net/netip"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/certauthority"
)

// StatusConfig holds what the status endpoint reports.
type StatusConfig struct {
	Version   string
	StartedAt time.Time
	IP        netip.Addr // The address devices use as their DNS server.
	Root      *x509.Certificate
	CheckHost string // A name only silencio's DNS answers and whose HTTPS the proxy answers, so the page can test DNS and trust together.
}

// Status is the controller for what every page needs and whether the caller is signed in.
type Status struct {
	cfg *StatusConfig
}

// NewStatus returns the Status controller for cfg.
func NewStatus(cfg *StatusConfig) *Status {
	return &Status{cfg: cfg}
}

// Register adds the endpoint to mux; anyone may call it.
func (c *Status) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/status", c.get)
}

// get reports what every page needs, and whether the request came from a signed-in user.
func (c *Status) get(w http.ResponseWriter, req *http.Request) {
	type certificate struct {
		SHA256  string    `json:"sha256"`
		Expires time.Time `json:"expires"`
	}
	type admin struct {
		SignedIn bool `json:"signedIn"`
	}

	_, err := auth.GetCaller(req.Context())
	writeJSON(w, struct {
		Version     string      `json:"version"`
		StartedAt   time.Time   `json:"startedAt"`
		IP          string      `json:"ip"`
		CheckHost   string      `json:"checkHost"`
		Certificate certificate `json:"certificate"`
		Admin       admin       `json:"admin"`
	}{
		Version:     c.cfg.Version,
		StartedAt:   c.cfg.StartedAt.UTC(),
		IP:          c.cfg.IP.String(),
		CheckHost:   c.cfg.CheckHost,
		Certificate: certificate{SHA256: certauthority.Fingerprint(c.cfg.Root), Expires: c.cfg.Root.NotAfter.UTC()},
		Admin:       admin{SignedIn: err == nil},
	})
}
