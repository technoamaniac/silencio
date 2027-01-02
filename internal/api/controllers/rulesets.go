package controllers

import (
	"cmp"
	"log/slog"
	"net/http"
	"time"

	"github.com/technoamaniac/silencio/internal/ruleset/source"
	"github.com/technoamaniac/silencio/internal/services/rulesets"
)

// Rulesets is the controller for what is loaded and the remote rulesets.
type Rulesets struct {
	service rulesets.Service
	log     *slog.Logger
}

// NewRulesets returns the Rulesets controller for service.
func NewRulesets(service rulesets.Service, log *slog.Logger) *Rulesets {
	return &Rulesets{service: service, log: log}
}

// Register adds the endpoints to mux; the service refuses anyone but the admin.
func (c *Rulesets) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/rulesets", c.list)
	mux.HandleFunc("GET /api/rulesets/status", c.status)
	mux.HandleFunc("POST /api/rulesets/refresh", c.refresh)
	mux.HandleFunc("GET /api/check", c.check)
	mux.HandleFunc("GET /api/remote-rulesets", c.listRemote)
}

// list lists what is loaded, with the lines each ruleset skipped and its rules that need updating, without any remote ruleset's URL.
func (c *Rulesets) list(w http.ResponseWriter, req *http.Request) {
	type skippedLine struct {
		Line   int    `json:"line"`
		Text   string `json:"text"`
		Reason string `json:"reason"`
	}
	type staleRule struct {
		Line int    `json:"line"`
		Text string `json:"text"`
		Runs int64  `json:"runs"`
	}
	type rulesetInfo struct {
		Name         string        `json:"name"`
		Key          string        `json:"key"`
		Source       string        `json:"source"`
		Rules        int           `json:"rules"`
		Hosts        int           `json:"hosts"`
		SkippedCount int           `json:"skippedCount"`
		Skipped      []skippedLine `json:"skipped"` // The first few of SkippedCount.
		Stale        []staleRule   `json:"stale"`
		Dropped      bool          `json:"dropped,omitempty"` // A host list left out, as the host lists reached limits.BlocklistEntries at it or one before it.
	}

	loaded, err := c.service.GetLoaded(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not read the rulesets")

		return
	}

	stale, err := c.service.GetStaleRules(req.Context())
	if err != nil {
		// The counts only add warnings, so the rulesets still load without them.
		c.log.WarnContext(req.Context(), "could not read which rules need updating", "err", err)
	}

	staleByKey := map[string][]staleRule{}
	for _, one := range stale {
		staleByKey[one.RulesetKey] = append(staleByKey[one.RulesetKey], staleRule{Line: one.Rule.Line, Text: one.Rule.Text, Runs: one.Runs})
	}

	list := []rulesetInfo{}
	for _, rs := range loaded.Rulesets {
		// A host list's entries are its rules and the sites it names.
		info := rulesetInfo{
			Name: rs.Name, Key: rs.Key, Source: cmp.Or(rs.Source, source.LocalName), Rules: len(rs.Rules) + rs.Entries, Hosts: rs.Domains.Len() + rs.Entries,
			SkippedCount: rs.SkippedCount, Skipped: []skippedLine{}, Stale: []staleRule{}, Dropped: rs.Dropped,
		}
		for _, skipped := range rs.Skipped {
			info.Skipped = append(info.Skipped, skippedLine{Line: skipped.Line, Text: skipped.Text, Reason: skipped.Reason})
		}

		info.Stale = append(info.Stale, staleByKey[rs.Key]...)

		list = append(list, info)
	}

	writeJSON(w, list)
}

// status says when the rulesets in use were loaded, and why the files couldn't be loaded since, if they couldn't.
func (c *Rulesets) status(w http.ResponseWriter, req *http.Request) {
	status, err := c.service.GetReloadStatus(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not read how the rulesets were loaded")

		return
	}

	var text string
	if status.Err != nil {
		text = status.Err.Error()
	}

	writeJSON(w, struct {
		LoadedAt time.Time `json:"loadedAt"`
		Error    string    `json:"error,omitempty"`
		Updating bool      `json:"updating"`
	}{status.LoadedAt.UTC(), text, status.Updating})
}

// check says whether silencio intercepts a domain and which rulesets make it do so, and which entries block or redirect it.
func (c *Rulesets) check(w http.ResponseWriter, req *http.Request) {
	checked, err := c.service.CheckHost(req.Context(), req.URL.Query().Get("host"))
	if err != nil {
		fail(w, req, c.log, err, "could not check the host")

		return
	}

	type match struct {
		List  string `json:"list"`
		Entry string `json:"entry"`
	}
	matches := []match{}
	for _, m := range checked.Matches {
		matches = append(matches, match{List: m.List, Entry: m.Entry})
	}

	var blocked, redirected *match
	if checked.Blocked != nil {
		blocked = &match{List: checked.Blocked.List, Entry: checked.Blocked.Entry}
	}

	if checked.Redirected != nil {
		redirected = &match{List: checked.Redirected.List, Entry: checked.Redirected.Entry}
	}

	writeJSON(w, struct {
		Host        string  `json:"host"`
		Intercepted bool    `json:"intercepted"`
		Matches     []match `json:"matches"`
		Blocked     *match  `json:"blocked,omitempty"`
		Redirected  *match  `json:"redirected,omitempty"`
	}{checked.Host, len(matches) > 0, matches, blocked, redirected})
}

// listRemote reports how each remote ruleset was last downloaded; its URL can hold an access token, so only the admin sees it.
func (c *Rulesets) listRemote(w http.ResponseWriter, req *http.Request) {
	type remoteInfo struct {
		URL         string    `json:"url"`
		Key         string    `json:"key"`
		LastChecked time.Time `json:"lastChecked,omitzero"`
		LastChanged time.Time `json:"lastChanged,omitzero"`
		Bytes       int64     `json:"bytes"`
		Error       string    `json:"error,omitempty"`
	}

	statuses, err := c.service.GetRemoteRulesets(req.Context())
	if err != nil {
		fail(w, req, c.log, err, "could not list the remote rulesets")

		return
	}

	list := []remoteInfo{}
	for _, st := range statuses {
		list = append(list, remoteInfo{URL: st.URL, Key: st.Key, LastChecked: derefTime(st.LastChecked), LastChanged: derefTime(st.LastChanged), Bytes: st.Bytes, Error: st.Error})
	}

	writeJSON(w, list)
}

// refresh asks for every remote ruleset to be downloaded and every changed file loaded, answering 202 at once, as the status says when it is done; the SameSite=Strict session cookie keeps other sites from calling it.
func (c *Rulesets) refresh(w http.ResponseWriter, req *http.Request) {
	if err := c.service.RefreshRulesets(req.Context()); err != nil {
		fail(w, req, c.log, err, "could not update the rulesets")

		return
	}

	w.WriteHeader(http.StatusAccepted)
}

// derefTime is *t in UTC, or the zero time for nil.
func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}

	return t.UTC()
}
