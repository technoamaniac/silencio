package controllers

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/certauthority"
	"github.com/technoamaniac/silencio/internal/models"
)

// decode reads the JSON body of resp into a T.
func decode[T any](t *testing.T, resp *http.Response) T {
	t.Helper()

	var v T
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}

	return v
}

// newRoot returns a new root certificate.
func newRoot(t *testing.T) *x509.Certificate {
	t.Helper()

	ca, err := certauthority.LoadOrCreate(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	return ca.Root()
}

func TestStatusGet(t *testing.T) {
	mux := http.NewServeMux()
	NewStatus(&StatusConfig{
		Version: "1.2.3", StartedAt: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC), IP: netip.MustParseAddr("192.168.1.2"),
		Root: newRoot(t), CheckHost: "check.silencio.internal",
	}).Register(mux)

	type status struct {
		Version     string
		IP          string
		CheckHost   string
		Certificate struct{ SHA256 string }
		Admin       struct{ SignedIn bool }
	}

	get := func(caller auth.Caller) status {
		req := httptest.NewRequest("GET", "/api/status", nil)
		if caller != nil {
			req = req.WithContext(auth.WithCaller(req.Context(), caller))
		}

		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)

		return decode[status](t, w.Result())
	}

	got := get(nil)
	if got.Version != "1.2.3" || got.IP != "192.168.1.2" || got.CheckHost != "check.silencio.internal" || got.Admin.SignedIn {
		t.Errorf("status = %+v, want the header fields and an admin who is not signed in", got)
	}

	if len(got.Certificate.SHA256) != 95 || strings.Count(got.Certificate.SHA256, ":") != 31 {
		t.Errorf("fingerprint = %q, want 32 colon-separated hex bytes", got.Certificate.SHA256)
	}

	if got := get(auth.NewUserCaller(models.User{Username: "admin", Admin: true})); !got.Admin.SignedIn {
		t.Error("status.admin.signedIn = false for a request with a caller")
	}
}
