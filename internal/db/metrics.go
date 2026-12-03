package db

import (
	"context"
	"database/sql"
	"slices"

	"github.com/doug-martin/goqu/v9"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// metricFieldLabels are the columns scanMetric reads, in order.
var metricFieldLabels = []any{"hour", "name", "key", "value"}

// GetMetricsInput says which counts to read: those for an hour from First to Last inclusive, and only those named in Names if it is not empty.
type GetMetricsInput struct {
	First, Last int64
	Names       []string
}

// GetTopMetricsInput says which Name's counts to add up by key, over the hours from First to Last inclusive, and how many keys to return.
type GetTopMetricsInput struct {
	Name        string
	First, Last int64
	Limit       int
}

// DeleteMetricsInput says which counts to drop: those for an hour before Before.
type DeleteMetricsInput struct {
	Before int64
}

// MetricTotal is what the counts of one name add up to for a key, over a range of hours.
type MetricTotal struct {
	Key   string
	Value int64
}

// Metrics is the queries on the counts kept by hour.
type Metrics interface {
	// Update adds every value to the one saved for its hour, name and key, in one transaction.
	Update(ctx context.Context, metrics []*models.Metric) error

	// Delete drops the counts that match input.
	Delete(ctx context.Context, input *DeleteMetricsInput) error

	// GetMetrics returns the counts that match input, oldest hour first.
	GetMetrics(ctx context.Context, input *GetMetricsInput) ([]*models.Metric, error)

	// GetTopMetrics returns the keys with the highest total, highest first.
	GetTopMetrics(ctx context.Context, input *GetTopMetricsInput) ([]*MetricTotal, error)
}

type metrics struct {
	conn *Conn
}

// NewMetrics returns the Metrics that run on conn.
func NewMetrics(conn *Conn) Metrics {
	return &metrics{conn: conn}
}

func (m *metrics) Update(ctx context.Context, items []*models.Metric) error {
	tx, err := m.conn.Begin(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "adding counts: %w", err)
	}

	defer tx.Rollback()

	for chunk := range slices.Chunk(items, maxRows) {
		records := make([]goqu.Record, len(chunk))
		for i, item := range chunk {
			records[i] = goqu.Record{"hour": item.Hour, "name": item.Name, "key": item.Key, "value": item.Value}
		}

		_, err := tx.Insert("metrics").Rows(records).
			OnConflict(goqu.DoUpdate("hour, name, key", goqu.Record{"value": goqu.L("value + excluded.value")})).
			Executor().ExecContext(ctx)
		if err != nil {
			return fault.Errorf(fault.Internal, "adding counts: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fault.Errorf(fault.Internal, "adding counts: %w", err)
	}

	return nil
}

func (m *metrics) Delete(ctx context.Context, input *DeleteMetricsInput) error {
	_, err := m.conn.Delete("metrics").Where(goqu.C("hour").Lt(input.Before)).Executor().ExecContext(ctx)
	if err != nil {
		return fault.Errorf(fault.Internal, "dropping old counts: %w", err)
	}

	return nil
}

func (m *metrics) GetMetrics(ctx context.Context, input *GetMetricsInput) ([]*models.Metric, error) {
	query := m.conn.Select("metrics").Select(metricFieldLabels...).Where(goqu.C("hour").Between(goqu.Range(input.First, input.Last)))
	if len(input.Names) > 0 {
		query = query.Where(goqu.C("name").In(input.Names))
	}

	rows, err := query.Order(goqu.C("hour").Asc(), goqu.C("name").Asc(), goqu.C("key").Asc()).Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading counts: %w", err)
	}

	defer rows.Close()

	metrics := []*models.Metric{}
	for rows.Next() {
		metric, err := scanMetric(rows)
		if err != nil {
			return nil, fault.Errorf(fault.Internal, "reading counts: %w", err)
		}

		metrics = append(metrics, metric)
	}

	if err := rows.Err(); err != nil {
		return nil, fault.Errorf(fault.Internal, "reading counts: %w", err)
	}

	return metrics, nil
}

func (m *metrics) GetTopMetrics(ctx context.Context, input *GetTopMetricsInput) ([]*MetricTotal, error) {
	rows, err := m.conn.Select("metrics").
		Select("key", goqu.SUM("value")).
		Where(goqu.C("name").Eq(input.Name), goqu.C("hour").Between(goqu.Range(input.First, input.Last))).
		GroupBy("key").Order(goqu.SUM("value").Desc(), goqu.C("key").Asc()).Limit(uint(input.Limit)).
		Executor().QueryContext(ctx)
	if err != nil {
		return nil, fault.Errorf(fault.Internal, "reading top counts: %w", err)
	}

	defer rows.Close()

	totals := []*MetricTotal{}
	for rows.Next() {
		total := &MetricTotal{}
		if err := rows.Scan(&total.Key, &total.Value); err != nil {
			return nil, fault.Errorf(fault.Internal, "reading top counts: %w", err)
		}

		totals = append(totals, total)
	}

	if err := rows.Err(); err != nil {
		return nil, fault.Errorf(fault.Internal, "reading top counts: %w", err)
	}

	return totals, nil
}

// scanMetric reads the metric in the current row of rows, which holds the metricFieldLabels columns.
func scanMetric(rows *sql.Rows) (*models.Metric, error) {
	metric := &models.Metric{}
	if err := rows.Scan(&metric.Hour, &metric.Name, &metric.Key, &metric.Value); err != nil {
		return nil, err
	}

	return metric, nil
}
