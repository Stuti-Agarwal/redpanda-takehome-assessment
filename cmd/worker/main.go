// Entry point for the triage worker; one binary serves either lane via LANE_TOPIC and GROUP_ID.
// run(): load and validate config, build adapters (kafka, llm, fetch, store), the pipeline and the handler, then start the ops server and consumer.
// On SIGTERM: stop polling and abandon the in-flight record uncommitted (it is replayed); every finished record was already committed, one commit per record. Then close clients.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/sync/errgroup"

	"cvetriage/internal/config"
	"cvetriage/internal/fetch"
	"cvetriage/internal/fix"
	"cvetriage/internal/graph"
	"cvetriage/internal/kafka"
	"cvetriage/internal/llm"
	"cvetriage/internal/match"
	"cvetriage/internal/ops"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/retry"
	"cvetriage/internal/store"
	"cvetriage/internal/triage"
	"cvetriage/internal/worker"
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
			fmt.Fprintln(os.Stderr, "worker:", err)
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
		fmt.Fprintln(os.Stderr, "worker:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, getenv func(string) string) error {
	cfg, err := config.LoadWorker(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	log := ops.NewLogger(os.Stdout, cfg.LogLevel, "worker").With("lane", cfg.Kafka.InputTopic)
	log.Info("starting", "config", cfg.Redacted())
	metrics := ops.NewMetrics(prometheus.DefaultRegisterer)
	// The series exists from start, so TriageWorkerDown's absent() means a dead worker, not an idle one.
	metrics.LaneOldest.WithLabelValues(cfg.Kafka.InputTopic).Set(0)

	db, err := store.New(ctx, cfg.DSN)
	if err != nil {
		return err
	}
	defer db.Close()

	// One breaker guards the model endpoint. While it is open the consumer
	// waits instead of failing records, so an outage grows consumer lag
	// rather than the dead-letter topic.
	breaker := &llm.Breaker{
		Failures: cfg.BreakerFailures,
		Cooldown: cfg.BreakerCooldown,
		OnChange: func(open bool) {
			log.Warn("model circuit breaker changed", "open", open)
			if open {
				metrics.BreakerOpen.Set(1)
			} else {
				metrics.BreakerOpen.Set(0)
			}
		},
	}
	cfg.LLM = pickEndpoint(ctx, cfg, log)
	if err := checkContext(ctx, cfg.LLM, cfg.MinContext); err != nil {
		return err
	}
	model := llm.New(cfg.LLM, breaker)
	model.OnWait = func(d time.Duration) { metrics.LLMWait.Observe(d.Seconds()) }
	model.OnUsage = func(prompt, completion int) {
		metrics.LLMTokens.WithLabelValues("prompt").Add(float64(prompt))
		metrics.LLMTokens.WithLabelValues("completion").Add(float64(completion))
	}
	model.OnCanary = func(ok bool) { metrics.Canaries.WithLabelValues(strconv.FormatBool(ok)).Inc() }
	verifier := model
	if cfg.Verify.Model != "" {
		if cfg.Verify.BaseURL == "" {
			cfg.Verify.BaseURL = cfg.LLM.BaseURL
		}
		// A separate endpoint gets no breaker: its failures must not pause
		// the main lane. A failed verify is tried again (VERIFY_RETRY_MAX),
		// then sends the record to review; every other failed call holds it
		// (Hold, up to maxOutageRounds).
		verifier = llm.New(cfg.Verify, nil)
	}

	fetcher := fetch.New(cfg.Fetch, log)
	fetcher.OnFailure = metrics.FetchFailures.Inc

	// The pipeline reads the inventory and the two optional reports from
	// files. It is built again after every `scan load` (see worker.Reloading),
	// so a new inventory needs no restart. Every pipeline shares one cache of
	// model answers, which do not depend on the graph.
	graphStore := &graph.Store{Pool: db.Pool()}
	cache := &triage.Cache{}
	build := func() (worker.Runner, error) {
		inventory, err := match.Load(cfg.InventoryPath)
		if err != nil {
			return nil, err
		}
		// Optional: a code-scan report (`scan reach`). Unset means no report.
		var scans *reach.Index
		if cfg.ReachPath != "" {
			if scans, err = reach.Load(cfg.ReachPath); err != nil {
				return nil, err
			}
			if ids := scans.Unpinned(inventory); len(ids) > 0 {
				log.Warn("call-path findings tie to no inventory asset, so they lift no priority", "count", len(ids), "cves", ids)
			}
		}
		// Optional: an OSV report (`scan vulns`). Unset means no report.
		var vulns *osv.Index
		if cfg.VulnsPath != "" {
			if vulns, err = osv.Load(cfg.VulnsPath); err != nil {
				return nil, err
			}
		}
		return triage.New(triage.Deps{
			LLM: model, Verifier: verifier, Fetcher: fetcher, KEV: db, Seen: db, Inventory: inventory, Reach: scans, Vulns: vulns,
			// Empty until `scan load -graph` has run; then every result lists who holds the package.
			Graph: graphStore, Cache: cache,
		}, triage.Options{
			MaxRepairs:   cfg.MaxRepairs,
			Mode:         cfg.Mode,
			Model:        cfg.LLM.Model,
			ReleaseNotes: cfg.ReleaseNotesFetch,
			VerifyRetry:  retry.Policy{Attempts: cfg.VerifyRetry.Attempts, Base: cfg.VerifyRetry.Base, Max: cfg.VerifyRetry.Max},
			Observe:      observeCall(metrics, log, cfg.VerifyRetry.Attempts),
		}), nil
	}
	pipeline, err := worker.NewReloading(ctx, graphStore.Version, build, log, metrics)
	if err != nil {
		return err
	}

	// The worker reads the database at the start of every record (KEV and
	// the previous result). Like a model outage, a database outage says
	// nothing about the record, so records wait for it instead of being
	// dead-lettered after a few seconds of retries.
	dbUp := func(ctx context.Context) bool {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return db.Ping(ctx) == nil
	}

	handler := &worker.Handler{
		Pipeline: pipeline,
		Topics:   worker.Topics{Results: cfg.Kafka.ResultsTopic, Alerts: cfg.Kafka.AlertsTopic, Fixes: cfg.Kafka.FixTopic},
		Metrics:  metrics,
		Log:      log,
	}
	if cfg.FixDir != "" {
		// Dry run unless FIX_REPO and GITHUB_TOKEN are both set: the diff is
		// attached to the result and nothing is sent anywhere.
		handler.Fix = fix.Fixer{Dir: cfg.FixDir, Log: log, GitHub: fix.GitHub{
			API: "https://api.github.com", Repo: cfg.FixRepo, Token: cfg.GitHubToken,
			Client: &http.Client{Timeout: 15 * time.Second},
		}}.For
	}
	consumer := &kafka.Consumer{
		Handle:   handler.Handle,
		DLQTopic: cfg.Kafka.DLQTopic,
		Retry:    retry.Policy{Attempts: cfg.Retry.Attempts, Base: cfg.Retry.Base, Max: cfg.Retry.Max},
		Gate: func(ctx context.Context) error {
			if err := breaker.Wait(ctx, model.Ping); err != nil {
				return err
			}
			for warned := false; !dbUp(ctx); {
				if !warned {
					log.Warn("database unreachable, holding records")
					warned = true
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Second):
				}
			}
			return nil
		},
		// The model's error is checked as well as the breaker: a step that
		// succeeds between two failed ones resets the count, so a crashing
		// model server may never open it.
		Down: func(ctx context.Context, err error, attempts int) (bool, error) {
			hold, err := model.Hold(ctx, err, attempts)
			return hold || !dbUp(ctx), err
		},
		OnHold: metrics.Holds.Inc,
		// A new graph load takes effect at the next poll batch.
		BeforeBatch: pipeline.Reload,
		Observe: func(outcome string, took time.Duration) {
			metrics.Records.WithLabelValues(outcome).Inc()
			metrics.HandlerSeconds.Observe(took.Seconds())
		},
		Oldest: func(ts time.Time) {
			at := 0.0
			if !ts.IsZero() {
				at = float64(ts.UnixMilli()) / 1000
			}
			metrics.LaneOldest.WithLabelValues(cfg.Kafka.InputTopic).Set(at)
		},
		Log: log,
	}
	// Made after the consumer, whose Revoked it calls on a rebalance.
	client, err := kafka.NewClient(cfg.Kafka, log, kgo.OnPartitionsRevoked(consumer.Revoked))
	if err != nil {
		return err
	}
	defer client.Close()
	consumer.Client = client

	ready := func(ctx context.Context) error {
		return errors.Join(db.Ping(ctx), client.Ping(ctx), model.Ping(ctx))
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return consumer.Run(ctx) })
	g.Go(func() error {
		watchLag(ctx, client, cfg.Kafka.Group, cfg.Kafka.InputTopic, metrics.LaneLag.WithLabelValues(cfg.Kafka.InputTopic), log)
		return nil
	})
	g.Go(func() error {
		return ops.ListenAndServe(ctx, cfg.OpsAddr, ops.Handler(prometheus.DefaultGatherer, ready, cfg.Pprof))
	})
	g.Go(func() error { handler.LogSummary(ctx); return nil })
	return g.Wait()
}

// lagEvery is how often the lane lag is read from the broker: Prometheus's
// default 1m scrape interval, which TriageWorkerDown also assumes. A fresher
// value is never scraped. Scrape faster, shorten it to match.
const lagEvery = time.Minute

// watchLag sets gauge to the lane's group lag every lagEvery until ctx ends.
// It reads the broker, not the consumer, so a consumer wedged before its
// next fetch still shows the records waiting for it.
func watchLag(ctx context.Context, cl *kgo.Client, group, topic string, gauge prometheus.Gauge, log *slog.Logger) {
	tick := time.NewTicker(lagEvery)
	defer tick.Stop()
	for {
		// Bounded by the interval, so one slow read never overlaps the next.
		lctx, cancel := context.WithTimeout(ctx, lagEvery)
		n, err := kafka.Lag(lctx, cl, group, topic)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Warn("lane lag not read; the gauge keeps its last value", "err", err)
		default:
			gauge.Set(float64(n))
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// observeCall turns the pipeline's report of each model call into metrics,
// and warns about rejected answers and failed second extractions.
func observeCall(metrics *ops.Metrics, log *slog.Logger, verifyTries int) func(triage.Call) {
	return func(c triage.Call) {
		switch {
		case c.Outcome == triage.OutcomeVerifyFailed:
			metrics.VerifyFailures.WithLabelValues(llm.Reason(c.Err)).Inc()
			log.Warn("second extraction failed", "cve", c.CVE, "attempt", c.Attempt, "of", verifyTries, "err", c.Err)
		case c.Outcome == triage.OutcomeVerifyExhausted:
			metrics.VerifyFailures.WithLabelValues("exhausted").Inc()
			log.Warn("second extraction gave up, result sent to review", "cve", c.CVE, "attempts", c.Attempt, "reason", triage.VerifyError, "err", c.Err)
		case c.Outcome != triage.OutcomeCalled:
			log.Warn("model answer rejected", "step", c.Step, "outcome", c.Outcome)
		case c.Err != nil:
			metrics.LLMErrors.WithLabelValues(c.Step).Inc()
		default:
			metrics.LLMSeconds.WithLabelValues(c.Step).Observe(c.Duration.Seconds())
			if c.Step == "repair" {
				metrics.Repairs.Inc()
			}
		}
	}
}
