package webui

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/clients"
	"github.com/technoamaniac/silencio/internal/metrics"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/subscription"
)

const (
	heartbeat     = 20 * time.Second
	maxNameLength = 64

	maxHostLength = 253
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
		Loaded: loaded{Rules: rules, Hosts: s.cfg.Rules.HostCount(), Rulesets: len(rulesets)},
	}
	if s.sessions.signedIn(req) {
		hosts, clients := append([]metrics.TopHost{}, snap.TopHosts...), append([]metrics.TopClient{}, snap.TopClients...)
		response.TopHosts, response.TopClients = &hosts, &clients
	}

	writeJSON(w, response)
}

// serveClients lists the devices seen.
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

		NotDecrypting bool `json:"notDecrypting"`
	}

	list := []client{}
	for _, c := range s.cfg.Clients.List() {
		list = append(list, client{IP: c.IP.String(), Name: c.Name, NameSource: c.NameSource, LastSeen: c.LastSeen.UTC(), Today: today{c.Blocked, c.Rewritten}, NotDecrypting: c.NotDecrypting})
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

// serveRulesets lists what is loaded; it is open to everyone because it says nothing about any device, and it never names a subscription's URL.
func (s *Server) serveRulesets(w http.ResponseWriter, _ *http.Request) {
	type skippedLine struct {
		Line   int    `json:"line"`
		Text   string `json:"text"`
		Reason string `json:"reason"`
	}
	type rulesetInfo struct {
		Name    string        `json:"name"`
		Key     string        `json:"key"`
		Source  string        `json:"source"`
		Rules   int           `json:"rules"`
		Hosts   int           `json:"hosts"`
		Skipped []skippedLine `json:"skipped"`
	}

	list := []rulesetInfo{}
	for _, rs := range s.cfg.Rules.Rulesets() {
		info := rulesetInfo{Name: rs.Name, Key: rs.Key, Source: cmp.Or(rs.Source, ruleset.SourceFile), Rules: len(rs.Rules), Hosts: rs.Domains.Len(), Skipped: []skippedLine{}}
		for _, skipped := range rs.Skipped {
			info.Skipped = append(info.Skipped, skippedLine{Line: skipped.Line, Text: skipped.Text, Reason: skipped.Reason})
		}

		list = append(list, info)
	}

	writeJSON(w, list)
}

// serveCheck says whether silencio intercepts a domain and which rulesets make it do so; a pasted address is reduced to its host name.
func (s *Server) serveCheck(w http.ResponseWriter, req *http.Request) {
	host := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("host")))
	if strings.Contains(host, "/") {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Hostname()
		} else if u, err := url.Parse("https://" + host); err == nil {
			host = u.Hostname()
		}
	}

	host = strings.TrimSuffix(host, ".")
	if _, ipErr := netip.ParseAddr(host); !strings.Contains(host, ".") || strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.ContainsAny(host, " \t") || ipErr == nil || len(host) > maxHostLength {
		http.Error(w, "a domain such as example.com is required", http.StatusBadRequest)

		return
	}

	type match struct {
		List  string `json:"list"`
		Entry string `json:"entry"`
	}
	matches := []match{}
	for _, m := range s.cfg.Rules.Lookup(host) {
		matches = append(matches, match{List: m.List, Entry: m.Entry})
	}

	writeJSON(w, struct {
		Host        string  `json:"host"`
		Intercepted bool    `json:"intercepted"`
		Matches     []match `json:"matches"`
	}{host, len(matches) > 0, matches})
}

// serveSubscriptions reports how each subscribed URL was last checked; admin only, because a URL can hold an access token.
func (s *Server) serveSubscriptions(w http.ResponseWriter, _ *http.Request) {
	type subscriptionInfo struct {
		URL         string    `json:"url"`
		Key         string    `json:"key"`
		LastChecked time.Time `json:"lastChecked,omitzero"`
		LastChanged time.Time `json:"lastChanged,omitzero"`
		Bytes       int64     `json:"bytes"`
		Error       string    `json:"error,omitempty"`
	}

	list := []subscriptionInfo{}
	for _, st := range s.cfg.Subscriptions.Status() {
		list = append(list, subscriptionInfo{URL: st.URL, Key: st.Key, LastChecked: st.LastChecked.UTC(), LastChanged: st.LastChanged.UTC(), Bytes: st.Bytes, Error: st.Error})
	}

	writeJSON(w, list)
}

// updateSubscriptions checks every subscription now and answers once done, or 202 if a check was already running; the SameSite=Strict session cookie keeps other sites from calling it.
func (s *Server) updateSubscriptions(w http.ResponseWriter, req *http.Request) {
	if !s.cfg.Subscriptions.Update(req.Context()) {
		w.WriteHeader(http.StatusAccepted)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

var (
	_ Stream        = (*activity.Log)(nil)
	_ Roster        = (*clients.Registry)(nil)
	_ Metrics       = (*metrics.Recorder)(nil)
	_ Subscriptions = (*subscription.Subscriber)(nil)
)
