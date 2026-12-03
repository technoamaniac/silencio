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
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/ruleset"
	"github.com/technoamaniac/silencio/internal/services/devices"
	"github.com/technoamaniac/silencio/internal/services/metrics"
	"github.com/technoamaniac/silencio/internal/subscription"
)

const (
	heartbeat = 20 * time.Second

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
		rangeName = string(metrics.Range7d)
	}

	snap, err := s.cfg.Metrics.Snapshot(req.Context(), &metrics.SnapshotInput{Range: metrics.Range(rangeName), Now: time.Now()})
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
		Range      string                `json:"range"`
		Buckets    []*metrics.Bucket     `json:"buckets"`
		Totals     metrics.Counts        `json:"totals"`
		Loaded     loaded                `json:"loaded"`
		TopHosts   *[]*metrics.TopHost   `json:"topBlockedHosts,omitempty"`
		TopDevices *[]*metrics.TopDevice `json:"topDevices,omitempty"`
	}{
		Range: string(snap.Range), Buckets: snap.Buckets, Totals: snap.Totals,
		Loaded: loaded{Rules: rules, Hosts: s.cfg.Rules.HostCount(), Rulesets: len(rulesets)},
	}
	if s.sessions.signedIn(req) {
		hosts, clients := append([]*metrics.TopHost{}, snap.TopHosts...), append([]*metrics.TopDevice{}, snap.TopDevices...)
		response.TopHosts, response.TopDevices = &hosts, &clients
	}

	writeJSON(w, response)
}

// serveDevices lists the devices seen.
func (s *Server) serveDevices(w http.ResponseWriter, req *http.Request) {
	type today struct {
		Blocked   int64 `json:"blocked"`
		Rewritten int64 `json:"rewritten"`
	}
	type device struct {
		IP       string     `json:"ip"`
		Hostname string     `json:"hostname"`
		LastSeen *time.Time `json:"lastSeen"`
		Today    today      `json:"today"`
	}

	devices, err := s.cfg.Devices.GetDevices(req.Context())
	if err != nil {
		s.fail(w, req, err, "could not list the devices")

		return
	}

	done, err := s.cfg.Metrics.GetDeviceActivity(req.Context())
	if err != nil {
		s.fail(w, req, err, "could not list the devices")

		return
	}

	todays := map[netip.Addr]*metrics.DeviceActivity{}
	for _, a := range done {
		todays[a.IP] = a
	}

	list := []device{}
	for _, d := range devices {
		a := todays[d.IP]
		if a == nil {
			a = &metrics.DeviceActivity{}
		}

		list = append(list, device{IP: d.IP.String(), Hostname: s.cfg.Hostnames.Name(d.IP), LastSeen: d.LastSeen, Today: today{a.Blocked, a.Rewritten}})
	}

	writeJSON(w, list)
}

// deleteDevice forgets a device until it is seen again.
func (s *Server) deleteDevice(w http.ResponseWriter, req *http.Request) {
	ip, err := netip.ParseAddr(req.PathValue("ip"))
	if err != nil {
		http.Error(w, "an IP address in the path is required", http.StatusBadRequest)

		return
	}

	if err := s.cfg.Devices.Delete(req.Context(), ip); err != nil {
		s.fail(w, req, err, "could not forget the device")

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

// fail answers with the status for err's kind; an error that is silencio's own fault is logged and what names the failure to the client.
func (s *Server) fail(w http.ResponseWriter, req *http.Request, err error, what string) {
	switch fault.KindOf(err) {
	case fault.Unauthorized:
		http.Error(w, err.Error(), http.StatusUnauthorized)
	case fault.Invalid:
		http.Error(w, err.Error(), http.StatusBadRequest)
	case fault.NotFound:
		http.Error(w, err.Error(), http.StatusNotFound)
	case fault.Conflict:
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		s.cfg.Log.Warn(what, "path", req.URL.Path, "err", err)
		http.Error(w, what, http.StatusInternalServerError)
	}
}

var (
	_ Stream        = (*activity.Log)(nil)
	_ Devices       = devices.Service(nil)
	_ Metrics       = metrics.Service(nil)
	_ Subscriptions = (*subscription.Subscriber)(nil)
)
