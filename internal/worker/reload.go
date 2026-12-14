// Reloading: picks up a new inventory without a restart. `scan load` counts every load in the database; once per poll batch the
// worker compares that count with the one its pipeline was built at, and builds a new pipeline from the files when it moved.

package worker

import (
	"context"
	"log/slog"
	"sync"

	"cvetriage/internal/cve"
	"cvetriage/internal/ops"
)

// Reloading is a Runner that rebuilds its pipeline after a load.
type Reloading struct {
	version func(ctx context.Context) (int64, error)
	build   func() (Runner, error)
	log     *slog.Logger
	metrics *ops.Metrics

	mu   sync.Mutex // guards seen and cur: Reload writes them, every partition reads cur
	seen int64
	cur  Runner
}

// NewReloading builds the first pipeline. The count is read before the
// files, so a load that lands in between is picked up by the next batch.
func NewReloading(ctx context.Context, version func(context.Context) (int64, error), build func() (Runner, error), log *slog.Logger, metrics *ops.Metrics) (*Reloading, error) {
	seen, err := version(ctx)
	if err != nil {
		return nil, err
	}
	cur, err := build()
	if err != nil {
		return nil, err
	}
	metrics.InventoryAt.SetToCurrentTime()
	return &Reloading{version: version, build: build, log: log, metrics: metrics, seen: seen, cur: cur}, nil
}

// Reload checks the load count and builds a new pipeline when it moved.
// The consumer calls it once per poll, before the poll's records, so a load
// takes effect at the next batch and one batch runs on one pipeline. A
// count that cannot be read keeps the current pipeline: the database is
// down, and the consumer's gate holds records until it is back. A failed
// rebuild keeps the current pipeline too, and is not retried until the
// next load; it counts in triage_inventory_reload_failures_total,
// and triage_inventory_loaded_timestamp_seconds keeps the time of the
// inventory still served.
func (r *Reloading) Reload(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, err := r.version(ctx); err == nil && v != r.seen {
		if next, err := r.build(); err != nil {
			r.log.Error("reload failed, keeping the inventory loaded before", "load", v, "err", err)
			r.metrics.ReloadFailures.Inc()
		} else {
			r.cur = next
			r.metrics.InventoryAt.SetToCurrentTime()
			r.log.Info("inventory reloaded", "load", v)
		}
		r.seen = v
	}
}

// Run runs the record on the pipeline of the last Reload.
func (r *Reloading) Run(ctx context.Context, rec cve.Record) (cve.Result, bool, error) {
	r.mu.Lock()
	cur := r.cur
	r.mu.Unlock()
	return cur.Run(ctx, rec)
}
