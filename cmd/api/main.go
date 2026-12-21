// Entry point for the JSON API and web pages (read-only apart from the reviewer's decide form).
// run(): load config, open the store with the api_ro role, build the handler, start the public and ops servers.
// Graceful shutdown on SIGTERM; /healthz, /readyz and /metrics come from internal/ops.

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"

	"cvetriage/internal/api"
	"cvetriage/internal/config"
	"cvetriage/internal/ops"
	"cvetriage/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		// OPS_ADDR is read directly: the probe must work even when the
		// rest of the configuration is what is broken.
		addr := os.Getenv("OPS_ADDR")
		if addr == "" {
			addr = ":9100"
		}
		// `healthcheck /healthz` asks only "is the process alive"; the default
		// also asks whether its dependencies answer.
		path := "/readyz"
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		if err := ops.Probe(addr, path); err != nil {
			fmt.Fprintln(os.Stderr, "api:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Once shutdown has begun, give signals back their default action so a
	// second Ctrl-C or SIGTERM ends a shutdown that is taking too long.
	go func() { <-ctx.Done(); stop() }()
	if err := run(ctx, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(1)
	}
}

// run holds everything main does, so it can return errors instead of exiting
// and deferred cleanup always happens.
func run(ctx context.Context, getenv func(string) string) error {
	cfg, err := config.LoadAPI(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	log := ops.NewLogger(os.Stdout, cfg.LogLevel, "api")
	log.Info("starting", "config", cfg.Redacted())

	db, err := store.New(ctx, cfg.DSN)
	if err != nil {
		return err
	}
	defer db.Close()

	// Two listeners: the API is what users reach; health and metrics stay on
	// a separate port that is never published outside the cluster.
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return ops.ListenAndServe(ctx, cfg.Addr, api.New(db, log)) })
	// Ready means "can serve a request": the database answers and the public
	// listener itself responds, so a wedged API port fails the probe too.
	ready := func(ctx context.Context) error {
		if err := db.Ping(ctx); err != nil {
			return fmt.Errorf("database: %w", err)
		}
		return ops.Get(ctx, cfg.Addr, "/static/style.css")
	}
	g.Go(func() error {
		return ops.ListenAndServe(ctx, cfg.OpsAddr, ops.Handler(prometheus.DefaultGatherer, ready, cfg.Pprof))
	})
	return g.Wait()
}
