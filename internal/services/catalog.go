// Package services is the catalog of every service, so a layer that uses several takes one value instead of a field for each.
package services

import (
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/services/bypasses"
	"github.com/technoamaniac/silencio/internal/services/devices"
	"github.com/technoamaniac/silencio/internal/services/livefeed"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/services/rulesets"
)

// Catalog holds one of each service.
type Catalog struct {
	Devices  devices.Service
	LiveFeed livefeed.Service
	Metrics  metrics.Service
	Rulesets rulesets.Service
	Bypasses bypasses.Service
}

// Config holds what the services are built from.
type Config struct {
	DB        *db.Client
	Counts    metrics.Flusher    // Saves counts still in memory, so a read includes them.
	Library   rulesets.Library   // The loaded rulesets.
	Refresher rulesets.Refresher // Downloads the remote rulesets and reloads every ruleset.
	Activity  livefeed.Source    // The memory of recent activity.
	Bypasser  bypasses.Bypasser  // The bypasses in effect.
}

// New returns the Catalog of services built from cfg.
func New(cfg *Config) *Catalog {
	return &Catalog{
		Devices:  devices.New(cfg.DB),
		LiveFeed: livefeed.New(cfg.Activity),
		Metrics:  metrics.New(cfg.DB, cfg.Counts),
		Rulesets: rulesets.New(cfg.DB, cfg.Library, cfg.Refresher, cfg.Counts),
		Bypasses: bypasses.New(cfg.Bypasser),
	}
}
