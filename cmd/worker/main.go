// Entry point for the triage worker; one binary serves either lane via LANE_TOPIC and GROUP_ID.
// run(): load and validate config, build adapters (kafka, llm, fetch, store), the pipeline and the handler, then start the ops server and,
// once one small completion shows the model accepts the request (checkRequestShape), the consumer.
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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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

	// One breaker guards each model endpoint. While it is open the consumer
	// waits instead of failing records, so an outage grows consumer lag
	// rather than the dead-letter topic.
	var models *failover
	newEndpoint := func(c config.LLM) *endpoint {
		breaker := &llm.Breaker{
			Failures: cfg.BreakerFailures,
			Cooldown: cfg.BreakerCooldown,
			OnChange: func(open bool) {
				log.Warn("model circuit breaker changed", "open", open, "url", c.BaseURL)
				// The gauge is the breaker of the endpoint in use: main's
				// opening moves a worker with a fallback onto it (now).
				if models.now().breaker.Open() {
					metrics.BreakerOpen.Set(1)
				} else {
					metrics.BreakerOpen.Set(0)
				}
			},
		}
		model := llm.New(c, breaker)
		model.OnWait = func(d time.Duration) { metrics.LLMWait.Observe(d.Seconds()) }
		model.OnUsage = func(prompt, completion int) {
			metrics.LLMTokens.WithLabelValues("prompt").Add(float64(prompt))
			metrics.LLMTokens.WithLabelValues("completion").Add(float64(completion))
		}
		model.OnCanary = func(ok bool) { metrics.Canaries.WithLabelValues(strconv.FormatBool(ok)).Inc() }
		on := cfg
		on.LLM = c
		return &endpoint{cfg: c, breaker: breaker, model: model, verifier: verifierFor(on, model), cache: &triage.Cache{}}
	}
	cfg.LLM = pickEndpoint(ctx, cfg, log)
	if err := checkContext(ctx, cfg.LLM, cfg.MinContext); err != nil {
		return err
	}
	models = &failover{main: newEndpoint(cfg.LLM), onMove: func(from, to config.LLM) {
		log.Warn("model endpoint moved to the fallback", "from_url", from.BaseURL, "from_model", from.Model,
			"url", to.BaseURL, "model", to.Model, "reason", "circuit breaker opened on "+from.BaseURL+"; stays until the worker restarts")
		metrics.OnFallback.Set(1)
	}}
	switch fb := fallbackOf(cfg); {
	case cfg.FallbackURL == "":
	case fb == cfg.LLM: // pickEndpoint chose the fallback
		metrics.OnFallback.Set(1)
	default:
		// Not checked against LLM_MIN_CONTEXT: compose sets that and the
		// bundled server's context from the same OLLAMA_CONTEXT_LENGTH, and
		// the check would load the fallback's model beside the main one.
		models.fallback = newEndpoint(fb)
	}

	fetcher := fetch.New(cfg.Fetch, log)
	fetcher.OnFailure = metrics.FetchFailures.Inc

	// The pipeline reads the inventory and the two optional reports from
	// files. It is built again after every `scan load` (see worker.Reloading),
	// so a new inventory needs no restart. Every pipeline on an endpoint
	// shares that endpoint's cache of model answers, which do not depend on
	// the graph.
	graphStore := &graph.Store{Pool: db.Pool()}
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
		p := pipelines{f: models, by: map[*endpoint]worker.Runner{}}
		for _, ep := range []*endpoint{models.main, models.fallback} {
			if ep == nil {
				continue
			}
			p.by[ep] = triage.New(triage.Deps{
				LLM: ep.model, Verifier: ep.verifier, Fetcher: fetcher, KEV: db, Seen: db, Inventory: inventory, Reach: scans, Vulns: vulns,
				// Empty until `scan load -graph` has run; then every result lists who holds the package.
				Graph: graphStore, Cache: ep.cache,
			}, triage.Options{
				MaxRepairs:   cfg.MaxRepairs,
				Mode:         cfg.Mode,
				Model:        ep.cfg.Model,
				ReleaseNotes: cfg.ReleaseNotesFetch,
				VerifyRetry:  retry.Policy{Attempts: cfg.VerifyRetry.Attempts, Base: cfg.VerifyRetry.Base, Max: cfg.VerifyRetry.Max},
				Observe:      observeCall(metrics, log, cfg.VerifyRetry.Attempts),
			})
		}
		return p, nil
	}
	pipeline, err := worker.NewReloading(ctx, graphStore.Version, build, log, metrics)
	if err != nil {
		return notMigrated(err)
	}

	// The worker reads the database at the start of every record (KEV and
	// the previous result). Like a model outage, a database outage says
	// nothing about the record, so records wait for it instead of being
	// dead-lettered after a few seconds of retries.
	dbUp := func(ctx context.Context) bool {
		// Ping waits no longer than a record's query would, so a database
		// too slow for those queries counts as down: held, not dead-lettered.
		return db.Ping(ctx) == nil
	}

	handler := &worker.Handler{
		Pipeline: pipeline,
		Topics:   worker.Topics{Results: cfg.Kafka.ResultsTopic, Alerts: cfg.Kafka.AlertsTopic, Fixes: cfg.Kafka.FixTopic},
		Metrics:  metrics,
		Log:      log,
		Versions: db,
	}
	if cfg.FixDir != "" {
		// One GitHub API call; fix.Fixer bounds a whole pull request (up to
		// seven calls) separately. shortcut: not measured, revisit if
		// GitHub calls time out while GitHub is up.
		const githubCallTimeout = 15 * time.Second
		// Dry run unless FIX_REPO and GITHUB_TOKEN are both set: the diff is
		// attached to the result and nothing is sent anywhere.
		handler.Fix = fix.Fixer{Dir: cfg.FixDir, Log: log, GitHub: fix.GitHub{
			API: "https://api.github.com", Repo: cfg.FixRepo, Token: cfg.GitHubToken,
			Client: &http.Client{Timeout: githubCallTimeout},
		}}.For
	}
	consumer := &kafka.Consumer{
		Handle:   handler.Handle,
		DLQTopic: cfg.Kafka.DLQTopic,
		Retry:    retry.Policy{Attempts: cfg.Retry.Attempts, Base: cfg.Retry.Base, Max: cfg.Retry.Max},
		Gate: func(ctx context.Context) error {
			if err := models.wait(ctx); err != nil {
				return err
			}
			for warned := false; !dbUp(ctx); {
				if !warned {
					log.Warn("database unreachable, holding records")
					warned = true
				}
				// Bounds, not a derivation: resuming waits at most this long,
				// small next to a record's seconds of model time, and a held
				// worker sends one ping per lane partition (3, dev/topics.sh)
				// per wait. shortcut: 2 s is not measured, revisit if the
				// drills show resuming lags a database restart.
				const dbRecheckWait = 2 * time.Second
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(dbRecheckWait):
				}
			}
			return nil
		},
		// The model's error is checked as well as the breaker: a step that
		// succeeds between two failed ones resets the count, so a crashing
		// model server may never open it.
		Down: func(ctx context.Context, err error, attempts int) (bool, error) {
			hold, err := models.now().model.Hold(ctx, err, attempts)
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
	// Made after the consumer, whose Revoked it calls on a rebalance and
	// whose Lost it calls when the group drops this member; unset, franz-go
	// does nothing on a loss and the record in flight runs on beside the new
	// owner.
	client, err := kafka.NewClient(cfg.Kafka, log,
		kgo.OnPartitionsRevoked(consumer.Revoked), kgo.OnPartitionsLost(consumer.Lost))
	if err != nil {
		return err
	}
	defer client.Close()
	consumer.Client = client

	// Strict precedence at the model: with one call at a time on the server,
	// the standard lane holds each call back while the priority lane has
	// records left, so a KEV hit waits for at most the one call in flight.
	if cfg.Kafka.YieldToGroup != "" {
		// Resuming lags the priority lane's last commit by at most this,
		// 1/40 of the fastest CPU call measured (40 s, README), and a held
		// call costs the broker one lag lookup (four requests) per second.
		const lagRecheck = time.Second
		yield := kafka.Precedence{
			Lag:   kafka.GroupLag(client, cfg.Kafka.YieldToGroup, true),
			Every: lagRecheck,
			OnError: func(err error) {
				log.Warn("priority lane lag check failed, not waiting for it", "group", cfg.Kafka.YieldToGroup, "err", err)
				metrics.LagCheckErrors.Inc()
			},
			OnHold: func(held bool) {
				if held {
					metrics.Yielding.Inc()
				} else {
					metrics.Yielding.Dec()
				}
			},
		}.Wait
		models.main.model.Yield = yield
		if models.fallback != nil {
			models.fallback.model.Yield = yield
		}
		// A verifier on the same server shares model's hooks (Client.For), so it
		// yields too; one on another server does not compete for this call.
	}

	ready := func(ctx context.Context) error {
		return errors.Join(db.Ping(ctx), client.Ping(ctx), models.now().model.Ping(ctx))
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if err := checkRequestShape(ctx, log, models.main.model, models.main.verifier); err != nil {
			return err
		}
		return consumer.Run(ctx)
	})
	g.Go(func() error {
		watchLag(ctx, client, cfg.Kafka.Group, metrics.LaneLag.WithLabelValues(cfg.Kafka.InputTopic), log)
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
// next fetch still shows the records waiting for it. shortcut: kadm counts a
// partition with no commit only while a member holds it, so a lane that has
// never committed and whose consumer never joined reads 0; list the topic's
// offsets as well if a worker is ever seen stuck before its first join.
func watchLag(ctx context.Context, cl *kgo.Client, group string, gauge prometheus.Gauge, log *slog.Logger) {
	lag := kafka.GroupLag(cl, group, false)
	tick := time.NewTicker(lagEvery)
	defer tick.Stop()
	for {
		// GroupLag bounds each read well inside lagEvery, so reads never overlap.
		n, err := lag(ctx)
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

// notMigrated points at the fix when the first query finds no table
// (SQLSTATE 42P01, undefined_table): the database was never migrated. Every
// other error, a refused connection included, is returned unchanged.
func notMigrated(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
		return fmt.Errorf("the schema is not migrated: run `make migrate` (or the migrate binary): %w", err)
	}
	return err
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

// verifierFor returns the client for the second extraction: the main client
// when VERIFY_MODEL is unset. A verify model on the main endpoint (VERIFY_BASE_URL
// unset or the same) shares that client's slots, breaker and key, so one model
// server sized for LLM_MAX_CONCURRENCY calls never gets more. A separate
// endpoint gets its own client and no breaker: its failures must not pause the
// main lane. A failed verify is tried again (VERIFY_RETRY_MAX), then sends the
// record to review. Its tokens are counted either way.
func verifierFor(cfg config.Worker, model *llm.Client) *llm.Client {
	v := cfg.Verify
	if v.Model == "" {
		return model
	}
	if v.BaseURL == "" || strings.TrimRight(v.BaseURL, "/") == strings.TrimRight(cfg.LLM.BaseURL, "/") {
		if v.APIKey == "" {
			v.APIKey = cfg.LLM.APIKey
		}
		return model.For(v)
	}
	verifier := llm.New(v, nil)
	verifier.OnUsage = model.OnUsage
	return verifier
}

// startSchema is the smallest structured answer, sent the way every step
// sends its schema.
var startSchema = []byte(`{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"],"additionalProperties":false}`)

// checkRequestShape makes one small completion on each client before any
// record is read, with the request fields every step sends. A permanent error
// (400, 413 or 422) means the endpoint rejects the request itself, say an
// unsupported temperature or reasoning_effort: every record would fail the
// same way and be dead-lettered, so the worker stops. A transient error
// (server down, model loading, quota spent) is only logged: the breaker and
// Hold keep records waiting until a canary completion is answered.
func checkRequestShape(ctx context.Context, log *slog.Logger, clients ...*llm.Client) error {
	for i, c := range clients {
		if slices.Contains(clients[:i], c) {
			continue
		}
		_, err := c.Complete(ctx, `Answer with the JSON object {"ok": true}.`, "Are you there?", startSchema)
		switch {
		case retry.IsPermanent(err):
			return fmt.Errorf("config: model %s rejects the worker's request (check LLM_REASONING_EFFORT, LLM_OMIT_TEMPERATURE, LLM_MAX_TOKENS_FIELD): %w", c.Model(), err)
		case err != nil:
			log.Warn("model did not answer the start check; records wait for it", "model", c.Model(), "err", err)
		}
	}
	return nil
}
