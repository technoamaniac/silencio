package db

import (
	"fmt"
	"testing"

	"github.com/technoamaniac/silencio/internal/models"
)

func count(hour int64, name, key string, value int64) *models.Metric {
	return &models.Metric{Hour: hour, Name: name, Key: key, Value: value}
}

// addSample saves counts for hours 100 and 101 and returns the client.
func addSample(t *testing.T) *Client {
	t.Helper()

	c := newClient(t)
	err := c.Metrics.Update(t.Context(), []*models.Metric{
		count(100, "blocked", "", 2), count(100, "allowed", "", 4), count(101, "blocked", "", 1),
		count(100, "host_blocked", "ads.example.com", 2), count(101, "host_blocked", "ads.example.com", 1), count(100, "host_blocked", "b.example.com", 3),
	})
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func TestMetricsUpdate(t *testing.T) {
	c := addSample(t)

	// Adding again sums the values.
	if err := c.Metrics.Update(t.Context(), []*models.Metric{count(100, "blocked", "", 1), count(100, "host_blocked", "ads.example.com", 1)}); err != nil {
		t.Fatal(err)
	}

	got, err := c.Metrics.GetMetrics(t.Context(), &GetMetricsInput{First: 100, Last: 100, Names: []string{"blocked", "host_blocked"}})
	want := []*models.Metric{count(100, "blocked", "", 3), count(100, "host_blocked", "ads.example.com", 3), count(100, "host_blocked", "b.example.com", 3)}
	if err != nil || !same(got, want) {
		t.Errorf("Get(100, 100) = %+v, %v, want %+v", got, err, want)
	}
}

func TestMetricsUpdateInChunks(t *testing.T) {
	c := newClient(t)
	var items []*models.Metric
	for i := range 2*maxRows + 1 {
		items = append(items, count(100, "host_blocked", fmt.Sprintf("h%04d.example.com", i), 1))
	}

	if err := c.Metrics.Update(t.Context(), items); err != nil {
		t.Fatal(err)
	}

	got, err := c.Metrics.GetTopMetrics(t.Context(), &GetTopMetricsInput{Name: "host_blocked", First: 100, Last: 100, Limit: len(items)})
	if err != nil || len(got) != len(items) {
		t.Errorf("GetTop after %d rows in chunks = %d totals, %v, want all of them", len(items), len(got), err)
	}
}

func TestMetricsDelete(t *testing.T) {
	c := addSample(t)
	if err := c.Metrics.Delete(t.Context(), &DeleteMetricsInput{Before: 101}); err != nil {
		t.Fatal(err)
	}

	got, err := c.Metrics.GetMetrics(t.Context(), &GetMetricsInput{Last: 1000})
	if err != nil || len(got) != 2 || got[0].Hour != 101 || got[1].Hour != 101 {
		t.Errorf("Get() after Delete(Before: 101) = %+v, %v, want only hour 101", got, err)
	}
}

func TestMetricsGetMetrics(t *testing.T) {
	c := addSample(t)

	tests := []struct {
		name  string
		input *GetMetricsInput
		want  []*models.Metric
	}{
		{"every name in the range, oldest first", &GetMetricsInput{First: 100, Last: 101, Names: []string{"blocked", "allowed"}}, []*models.Metric{count(100, "allowed", "", 4), count(100, "blocked", "", 2), count(101, "blocked", "", 1)}},
		{"one hour", &GetMetricsInput{First: 101, Last: 101, Names: []string{"blocked"}}, []*models.Metric{count(101, "blocked", "", 1)}},
		{"a name nothing has", &GetMetricsInput{First: 100, Last: 101, Names: []string{"removed"}}, []*models.Metric{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := c.Metrics.GetMetrics(t.Context(), tt.input); err != nil || !same(got, tt.want) {
				t.Errorf("Get(%+v) = %+v, %v, want %+v", tt.input, got, err, tt.want)
			}
		})
	}
}

func TestMetricsGetTopMetrics(t *testing.T) {
	c := addSample(t)

	want := []*MetricTotal{{"ads.example.com", 3}, {"b.example.com", 3}} // Equal totals go by key.
	if got, err := c.Metrics.GetTopMetrics(t.Context(), &GetTopMetricsInput{Name: "host_blocked", First: 100, Last: 101, Limit: 10}); err != nil || !same(got, want) {
		t.Errorf("GetTop(host_blocked, 100, 101) = %+v, %v, want %+v", got, err, want)
	}

	if got, err := c.Metrics.GetTopMetrics(t.Context(), &GetTopMetricsInput{Name: "host_blocked", First: 100, Last: 100, Limit: 1}); err != nil || len(got) != 1 || got[0].Key != "b.example.com" {
		t.Errorf("GetTop(host_blocked, 100, 100, limit 1) = %+v, %v, want b.example.com", got, err)
	}

	if got, err := c.Metrics.GetTopMetrics(t.Context(), &GetTopMetricsInput{Name: "host_blocked", First: 100, Last: 101}); err != nil || !same(got, want) {
		t.Errorf("GetTop(host_blocked, 100, 101, no limit) = %+v, %v, want every key: %+v", got, err, want)
	}
}
