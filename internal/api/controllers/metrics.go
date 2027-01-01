package controllers

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/technoamaniac/silencio/internal/services"
	"github.com/technoamaniac/silencio/internal/services/metrics"
)

// Metrics is the controller for what silencio counted.
type Metrics struct {
	services *services.Catalog
	log      *slog.Logger
}

// NewMetrics returns the Metrics controller, which also reports how much is loaded.
func NewMetrics(catalog *services.Catalog, log *slog.Logger) *Metrics {
	return &Metrics{services: catalog, log: log}
}

// Register adds the endpoints to mux; the service refuses anyone but the admin.
func (c *Metrics) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/metrics", c.get)
}

// get reports counts over a range, with the hosts and devices blocked most and the rules used most.
func (c *Metrics) get(w http.ResponseWriter, req *http.Request) {
	rangeName := req.URL.Query().Get("range")
	if rangeName == "" {
		rangeName = string(metrics.Range7d)
	}

	location, err := locationFrom(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	snap, err := c.services.Metrics.GetSnapshot(req.Context(), &metrics.SnapshotInput{Range: metrics.Range(rangeName), Location: location})
	if errors.Is(err, metrics.ErrRange) {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	if err != nil {
		fail(w, req, c.log, err, "could not read metrics")

		return
	}

	loaded, err := c.services.Rulesets.GetLoaded(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not read the rulesets")

		return
	}

	type loadedCounts struct {
		Rules    int `json:"rules"`
		Hosts    int `json:"hosts"`
		Rulesets int `json:"rulesets"`
	}
	writeJSON(w, struct {
		Range      string               `json:"range"`
		Buckets    []*metrics.Bucket    `json:"buckets"`
		Totals     metrics.Counts       `json:"totals"`
		Loaded     loadedCounts         `json:"loaded"`
		TopHosts   []*metrics.TopHost   `json:"topBlockedHosts"`
		TopDevices []*metrics.TopDevice `json:"topDevices"`
		TopRules   []*metrics.TopRule   `json:"topRules"`
	}{
		Range: string(snap.Range), Buckets: snap.Buckets, Totals: snap.Totals,
		Loaded:   loadedCounts{Rules: loaded.Rules, Hosts: loaded.Hosts, Rulesets: len(loaded.Rulesets)},
		TopHosts: append([]*metrics.TopHost{}, snap.TopHosts...), TopDevices: append([]*metrics.TopDevice{}, snap.TopDevices...),
		TopRules: append([]*metrics.TopRule{}, snap.TopRules...),
	})
}
