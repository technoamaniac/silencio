// Package controllers has one controller per service the API exposes, each with its own routes.
package controllers

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/technoamaniac/silencio/internal/fault"
)

// writeJSON sends v as JSON that browsers must not cache.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// fail answers with the status for err's kind; an error that is silencio's own fault is logged, and the client is told only what.
func fail(w http.ResponseWriter, req *http.Request, log *slog.Logger, err error, what string) {
	switch fault.KindOf(err) {
	case fault.Unauthorized:
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case fault.Invalid:
		http.Error(w, err.Error(), http.StatusBadRequest)
	case fault.NotFound:
		http.Error(w, err.Error(), http.StatusNotFound)
	case fault.Conflict:
		http.Error(w, err.Error(), http.StatusConflict)
	case fault.Limited:
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	default:
		log.Error(what, "path", req.URL.Path, "err", err)
		http.Error(w, what, http.StatusInternalServerError)
	}
}
