// Reloading: a new load count rebuilds the pipeline once, at the next Reload (one per batch), never per record; a failed rebuild or an unreadable count keeps the old one.

package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"cvetriage/internal/cve"
)

// named returns its name as the result's CVE id, so a test sees which
// pipeline ran.
type named string

func (n named) Run(context.Context, cve.Record) (cve.Result, bool, error) {
	return cve.Result{CVEID: string(n)}, false, nil
}

func TestReloadingRebuildsAfterALoad(t *testing.T) {
	ctx := context.Background()
	var (
		load     int64 = 1
		dbErr    error
		builds   int
		builtAt  int64
		next     Runner = named("first")
		buildErr error
	)
	r, err := NewReloading(ctx,
		func(context.Context) (int64, error) { return load, dbErr },
		func(v int64) (Runner, error) { builds, builtAt = builds+1, v; return next, buildErr },
		slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	if got := ran(); got != "first" || builds != 1 || builtAt != 1 {
		t.Errorf("no load yet: ran %s, %d builds at load %d", got, builds, builtAt)
	}

	// A load lands mid-batch: the batch's records keep the pipeline they started on.
	load, next = 2, named("second")
	if got := ran(); got != "first" || builds != 1 {
		t.Errorf("a record rebuilt the pipeline: ran %s, %d builds", got, builds)
	}
	r.Reload(ctx)
	if got := ran(); got != "second" || builds != 2 || builtAt != 2 {
		t.Errorf("next batch: ran %s, %d builds at load %d", got, builds, builtAt)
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

	load, dbErr = 4, errors.New("connection refused")
	r.Reload(ctx)
	if got := ran(); got != "second" || builds != 3 {
		t.Errorf("unreadable count: ran %s, %d builds", got, builds)
	}
}
