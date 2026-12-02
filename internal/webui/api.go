package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/clients"
	"github.com/technoamaniac/silencio/internal/metrics"
)

const (
	heartbeat     = 20 * time.Second
	maxNameLength = 64
)

// writeJSON sends v as JSON that browsers must not cache.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// serveEvents streams the remembered events and then live ones as server-sent events; EventSource resumes with Last-Event-ID.
func (s *Server) serveEvents(w http.ResponseWriter, req *http.Request) {
	var after int64
	_, _ = fmt.Sscan(req.Header.Get("Last-Event-ID"), &after)

	flusher := http.NewResponseController(w)
	header := w.Header()
	header.Set("Content-Type", "text/event-stream")
	header.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = flusher.Flush()

	stream := s.cfg.Activity.Subscribe(req.Context(), after)
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()

	for {
		select {
		case event, ok := <-stream:
			if !ok {
				return
			}

			data, err := json.Marshal(event)
			if err != nil {
				return
			}

			if _, err := fmt.Fprintf(w, "id: %d\nevent: request\ndata: %s\n\n", event.ID, data); err != nil {
				return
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
	}
}

// serveMetrics reports counts over a range; which hosts and devices were blocked most is shown only to the admin.
func (s *Server) serveMetrics(w http.ResponseWriter, req *http.Request) {
	rangeName := req.URL.Query().Get("range")
	if rangeName == "" {
		rangeName = "7d"
	}

	snap, err := s.cfg.Metrics.Snapshot(req.Context(), rangeName, time.Now())
	if errors.Is(err, metrics.ErrRange) {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}

	if err != nil {
		s.cfg.Log.Warn("could not read metrics", "range", rangeName, "err", err)
		http.Error(w, "could not read metrics", http.StatusInternalServerError)

		return
	}

	rules := 0
	rulesets := s.cfg.Rules.Rulesets()
	for _, rs := range rulesets {
		rules += len(rs.Rules)
	}

	type loaded struct {
		Rules    int `json:"rules"`
		Hosts    int `json:"hosts"`
		Rulesets int `json:"rulesets"`
	}
	response := struct {
		Range      string               `json:"range"`
		Buckets    []metrics.Bucket     `json:"buckets"`
		Totals     metrics.Counts       `json:"totals"`
		Loaded     loaded               `json:"loaded"`
		TopHosts   *[]metrics.TopHost   `json:"topBlockedHosts,omitempty"`
		TopClients *[]metrics.TopClient `json:"topClients,omitempty"`
	}{
		Range: snap.Range, Buckets: snap.Buckets, Totals: snap.Totals,
		Loaded: loaded{Rules: rules, Hosts: len(s.cfg.Rules.Hosts()), Rulesets: len(rulesets)},
	}
	if s.sessions.signedIn(req) {
		hosts, clients := append([]metrics.TopHost{}, snap.TopHosts...), append([]metrics.TopClient{}, snap.TopClients...)
		response.TopHosts, response.TopClients = &hosts, &clients
	}

	writeJSON(w, response)
}

// serveClients lists the devices seen, with the hosts silencio stopped decrypting for each.
func (s *Server) serveClients(w http.ResponseWriter, _ *http.Request) {
	type today struct {
		Blocked   int64 `json:"blocked"`
		Rewritten int64 `json:"rewritten"`
	}
	type client struct {
		IP         string    `json:"ip"`
		Name       string    `json:"name"`
		NameSource string    `json:"nameSource"`
		LastSeen   time.Time `json:"lastSeen"`
		Today      today     `json:"today"`
		Pinned     []string  `json:"pinned"`
	}

	pinned := s.cfg.Pinned.Pinned()
	list := []client{}
	for _, c := range s.cfg.Clients.List() {
		hosts := pinned[c.IP]
		if hosts == nil {
			hosts = []string{}
		}

		list = append(list, client{IP: c.IP.String(), Name: c.Name, NameSource: c.NameSource, LastSeen: c.LastSeen.UTC(), Today: today{c.Blocked, c.Rewritten}, Pinned: hosts})
	}

	writeJSON(w, list)
}

// renameClient gives a device the name in the body; an empty name goes back to the guessed one.
func (s *Server) renameClient(w http.ResponseWriter, req *http.Request) {
	ip, err := netip.ParseAddr(req.PathValue("ip"))
	var body struct {
		Name string `json:"name"`
	}
	if err != nil || json.NewDecoder(http.MaxBytesReader(w, req.Body, maxBodyBytes)).Decode(&body) != nil || len(strings.TrimSpace(body.Name)) > maxNameLength {
		http.Error(w, "an IP address in the path and a name of at most 64 characters in the body are required", http.StatusBadRequest)

		return
	}

	if err := s.cfg.Clients.Rename(req.Context(), ip, body.Name); err != nil {
		s.cfg.Log.Warn("could not rename device", "client", ip, "err", err)
		http.Error(w, "could not save the name", http.StatusInternalServerError)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// serveRulesets lists what is loaded; it is open to everyone because it says nothing about any device.
func (s *Server) serveRulesets(w http.ResponseWriter, _ *http.Request) {
	type skippedLine struct {
		Line   int    `json:"line"`
		Text   string `json:"text"`
		Reason string `json:"reason"`
	}
	type rulesetInfo struct {
		Name    string        `json:"name"`
		Rules   int           `json:"rules"`
		Hosts   []string      `json:"hosts"`
		Skipped []skippedLine `json:"skipped"`
	}

	list := []rulesetInfo{}
	for _, rs := range s.cfg.Rules.Rulesets() {
		info := rulesetInfo{Name: rs.Name, Rules: len(rs.Rules), Hosts: rs.Domains.List(), Skipped: []skippedLine{}}
		for _, skipped := range rs.Skipped {
			info.Skipped = append(info.Skipped, skippedLine{Line: skipped.Line, Text: skipped.Text, Reason: skipped.Reason})
		}

		list = append(list, info)
	}

	writeJSON(w, list)
}

var (
	_ Stream  = (*activity.Log)(nil)
	_ Roster  = (*clients.Registry)(nil)
	_ Metrics = (*metrics.Recorder)(nil)
)
