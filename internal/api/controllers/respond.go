// Package controllers has one controller per service the API exposes, each with its own routes.
package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// writeJSON sends v as JSON that browsers must not cache.
func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

// writeJSONStatus sends v as JSON that browsers must not cache, with status.
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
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

// locationFrom returns the time zone named by the request's tz query, an IANA name such as Europe/Example, or nil if it names none.
func locationFrom(req *http.Request) (*time.Location, error) {
	name := req.URL.Query().Get("tz")
	if name == "" {
		return nil, nil
	}

	location, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("tz must be a time zone name such as Europe/Example: %w", err)
	}

	return location, nil
}
