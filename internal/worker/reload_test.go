// Reloading: a new load count rebuilds the pipeline once, at the next Reload (one per batch), never per record; a failed rebuild or an unreadable count keeps the old one; a failed rebuild counts once under build and leaves the inventory time alone, an unreadable count under check.

package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"cvetriage/internal/cve"
	"cvetriage/internal/ops"
)

// named returns its name as the result's CVE id, so a test sees which
// pipeline ran.
type named string

func (n named) Run(context.Context, cve.Record) (cve.Result, bool, error) {
	return cve.Result{CVEID: string(n)}, false, nil
}

func TestReloadingRebuildsAfterALoad(t *testing.T) {
	ctx := context.Background()
	metrics := ops.NewMetrics(prometheus.NewRegistry())
	var (
		load     int64 = 1
		dbErr    error
		builds   int
		next     Runner = named("first")
		buildErr error
	)
	r, err := NewReloading(ctx,
		func(context.Context) (int64, error) { return load, dbErr },
		func() (Runner, error) { builds++; return next, buildErr },
		slog.New(slog.NewTextHandler(io.Discard, nil)), metrics)
	if err != nil {
		t.Fatal(err)
	}
	ran := func() string {
		t.Helper()
		res, _, err := r.Run(ctx, cve.Record{})
		if err != nil {
			t.Fatal(err)
		}
		return res.CVEID
	}
	if got := ran(); got != "first" || builds != 1 {
		t.Errorf("no load yet: ran %s, %d builds", got, builds)
	}
	if testutil.ToFloat64(metrics.InventoryAt) == 0 {
		t.Error("first build: inventory time not set")
	}

	// A load lands mid-batch: the batch's records keep the pipeline they started on.
	load, next = 2, named("second")
	if got := ran(); got != "first" || builds != 1 {
		t.Errorf("a record rebuilt the pipeline: ran %s, %d builds", got, builds)
	}
	metrics.InventoryAt.Set(0)
	r.Reload(ctx)
	if got := ran(); got != "second" || builds != 2 {
		t.Errorf("next batch: ran %s, %d builds", got, builds)
	}
	servedAt := testutil.ToFloat64(metrics.InventoryAt)
	if servedAt == 0 {
		t.Error("rebuild: inventory time not set")
	}
	r.Reload(ctx)
	if builds != 2 {
		t.Errorf("same load again: %d builds", builds)
	}

	load, next, buildErr = 3, nil, errors.New("inventory.json: unexpected end of JSON input")
	r.Reload(ctx)
	if got := ran(); got != "second" || builds != 3 {
		t.Errorf("failed rebuild: ran %s, %d builds", got, builds)
	}
	r.Reload(ctx)
	if builds != 3 {
		t.Errorf("a failed rebuild is retried before the next load: %d builds", builds)
	}
	if got := testutil.ToFloat64(metrics.ReloadFailures.WithLabelValues("build")); got != 1 {
		t.Errorf("failed rebuild counted %v times, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.InventoryAt); got != servedAt {
		t.Errorf("failed rebuild moved the inventory time from %v to %v", servedAt, got)
	}

	load, dbErr = 4, errors.New("connection refused")
	r.Reload(ctx)
	if got := ran(); got != "second" || builds != 3 {
		t.Errorf("unreadable count: ran %s, %d builds", got, builds)
	}
	if got := testutil.ToFloat64(metrics.ReloadFailures.WithLabelValues("check")); got != 1 {
		t.Errorf("unreadable count counted %v times, want 1", got)
	}
}
