package controllers

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/fault"
)

func TestWriteJSON(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSON(w, map[string]int{"n": 1})

	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || strings.TrimSpace(w.Body.String()) != `{"n":1}` {
		t.Errorf("writeJSON() sent %q with headers %v, want the body as uncached JSON", w.Body.String(), w.Header())
	}
}

func TestFail(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
		body string
	}{
		{"unauthorized", fault.Errorf(fault.Unauthorized, "sign in"), http.StatusUnauthorized, "sign in"},
		{"invalid", fault.Errorf(fault.Invalid, "bad host"), http.StatusBadRequest, "bad host"},
		{"not found", fault.Errorf(fault.NotFound, "no such"), http.StatusNotFound, "no such"},
		{"conflict", fault.Errorf(fault.Conflict, "taken"), http.StatusConflict, "taken"},
		{"limited", fault.Errorf(fault.Limited, "slow down"), http.StatusTooManyRequests, "slow down"},
		{"internal hides its cause", errors.New("disk on fire"), http.StatusInternalServerError, "could not do it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			fail(w, httptest.NewRequest("GET", "/api/x", nil), slog.New(slog.DiscardHandler), tt.err, "could not do it")

			if w.Code != tt.want || !strings.Contains(w.Body.String(), tt.body) || strings.Contains(w.Body.String(), "disk on fire") {
				t.Errorf("fail(%v) = %d %q, want %d containing %q", tt.err, w.Code, w.Body.String(), tt.want, tt.body)
			}
		})
	}
}
