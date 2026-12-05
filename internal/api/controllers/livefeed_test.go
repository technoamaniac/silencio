package controllers

import (
	"bufio"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/activity"
	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/fault"
)

// deniedFeed refuses everyone.
type deniedFeed struct{}

func (deniedFeed) Subscribe(context.Context, int64) (*activity.Subscription, error) {
	return nil, auth.ErrAdminRequired
}

// openFeed replays what an activity.Log remembers.
type openFeed struct{ log *activity.Log }

func (f openFeed) Subscribe(ctx context.Context, after int64) (*activity.Subscription, error) {
	return f.log.Subscribe(ctx, after), nil
}

func TestLiveFeedStream(t *testing.T) {
	log := activity.New(nil)
	for _, host := range []string{"one.example.com", "two.example.com"} {
		log.Record(activity.Event{Kind: activity.KindHTTP, Host: host, Action: activity.HTTPBlocked, Client: activity.Client{IP: phone}})
	}

	mux := http.NewServeMux()
	NewLiveFeed(openFeed{log}, slog.New(slog.DiscardHandler)).Register(mux)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	req, _ := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/api/events", nil)
	req.Header.Set("Last-Event-ID", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	defer resp.Body.Close()

	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", resp.Header.Get("Content-Type"))
	}

	lines := bufio.NewScanner(resp.Body)
	var got []string
	for lines.Scan() && len(got) < 3 {
		got = append(got, lines.Text())
	}

	want := []string{"id: 2", "event: request"}
	if !slices.Equal(got[:2], want) || !strings.Contains(got[2], `"host":"two.example.com"`) {
		t.Errorf("stream began %q, want the event after id 1 only", got)
	}
}

func TestLiveFeedStreamRefusesWhatTheServiceRefuses(t *testing.T) {
	mux := http.NewServeMux()
	NewLiveFeed(deniedFeed{}, slog.New(slog.DiscardHandler)).Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/events", nil))

	if w.Code != http.StatusUnauthorized || fault.KindOf(auth.ErrAdminRequired) != fault.Unauthorized {
		t.Errorf("GET /api/events with the service refusing = %d, want 401 and no stream", w.Code)
	}
}
