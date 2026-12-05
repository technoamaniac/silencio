package controllers

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/services/livefeed"
)

const (
	heartbeat = 20 * time.Second
	// batchInterval is the least time between writes, so a busy feed sends many events at once yet stays well inside the backlog.
	batchInterval = 10 * time.Millisecond
)

// LiveFeed is the controller for the live feed.
type LiveFeed struct {
	service livefeed.Service
	log     *slog.Logger
}

// NewLiveFeed returns the LiveFeed controller for service.
func NewLiveFeed(service livefeed.Service, log *slog.Logger) *LiveFeed {
	return &LiveFeed{service: service, log: log}
}

// Register adds the endpoints to mux; the service refuses anyone but the admin.
func (c *LiveFeed) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/events", c.stream)
}

// stream sends the remembered events and then live ones as server-sent events, at most one write each batchInterval; EventSource resumes with Last-Event-ID.
func (c *LiveFeed) stream(w http.ResponseWriter, req *http.Request) {
	var after int64
	_, _ = fmt.Sscan(req.Header.Get("Last-Event-ID"), &after)

	sub, err := c.service.Subscribe(req.Context(), after)
	if err != nil {
		fail(w, req, c.log, err, "could not stream events")

		return
	}

	flusher := http.NewResponseController(w)
	header := w.Header()
	header.Set("Content-Type", "text/event-stream")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = flusher.Flush()

	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()

	pause := time.NewTimer(0)
	defer pause.Stop()

	var events []activity.Event
	for {
		select {
		case <-sub.Ready():
			events = sub.Read(events[:0])
			for _, event := range events {
				data, err := json.Marshal(event)
				if err != nil {
					return
				}

				if _, err := fmt.Fprintf(w, "id: %d\nevent: request\ndata: %s\n\n", event.ID, data); err != nil {
					return
				}
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
		case <-req.Context().Done():
			return
		}

		if flusher.Flush() != nil {
			return
		}

		pause.Reset(batchInterval)
		select {
		case <-pause.C:
		case <-req.Context().Done():
			return
		}
	}
}
