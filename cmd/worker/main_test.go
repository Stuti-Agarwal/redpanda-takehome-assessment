// observeCall: a failed second extraction is counted by reason, and one that
// gave up is counted as exhausted.
// checkRequestShape: a 400 at start stops the worker, a down server does not.
// verifierFor: a verifier on the main endpoint shares its slots and follows hooks set later.
// notMigrated: only an undefined-table error gets the `make migrate` hint.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"

	"cvetriage/internal/config"
	"cvetriage/internal/llm"
	"cvetriage/internal/ops"
	"cvetriage/internal/triage"
)

func TestObserveCallCountsVerifyFailures(t *testing.T) {
	reg := prometheus.NewRegistry()
	observe := observeCall(ops.NewMetrics(reg), slog.New(slog.NewTextHandler(io.Discard, nil)), 3)
	observe(triage.Call{Step: "verify", Outcome: triage.OutcomeVerifyFailed, Err: context.DeadlineExceeded, CVE: "CVE-2026-10001", Attempt: 1})
	observe(triage.Call{Step: "verify", Outcome: triage.OutcomeVerifyExhausted, Err: context.DeadlineExceeded, CVE: "CVE-2026-10001", Attempt: 3})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if f.GetName() == "triage_verify_failures_total" {
			for _, m := range f.GetMetric() {
				got[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
			}
		}
	}
	if len(got) != 2 || got["timeout"] != 1 || got["exhausted"] != 1 {
		t.Errorf("triage_verify_failures_total = %v, want timeout 1 and exhausted 1", got)
	}
}

// checkRequestShape stops the worker when the endpoint rejects the request
// itself, and lets it start when the server is only down.
func TestCheckRequestShape(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.LLM{Model: "m", Timeout: 5 * time.Second, MaxTokens: 16, ReasoningEffort: "none"}

	rejects := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"Unsupported parameter: reasoning_effort"}`)
	}))
	defer rejects.Close()
	cfg.BaseURL = rejects.URL
	err := checkRequestShape(context.Background(), log, llm.New(cfg, nil))
	if err == nil || !strings.Contains(err.Error(), "status 400") || !strings.Contains(err.Error(), "reasoning_effort") {
		t.Errorf("400 at start: err = %v, want a config error naming the status and body", err)
	}

	cfg.BaseURL = "http://127.0.0.1:1" // nothing listens: the server is down
	if err := checkRequestShape(context.Background(), log, llm.New(cfg, nil)); err != nil {
		t.Errorf("server down at start: err = %v, want nil (the breaker holds records)", err)
	}
}

// A verifier on the main endpoint shares its slots, so with concurrency 1 a
// main call and a verify call never reach the server together, and its tokens
// are counted. The token hook is set after verifierFor, as run sets the hook
// that makes calls yield to the priority lane: a hook set on the main client
// later must reach the verifier too.
func TestVerifierSharesEndpoint(t *testing.T) {
	var inFlight atomic.Int32
	var overlapped atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if inFlight.Add(1) > 1 {
			overlapped.Store(true)
		}
		defer inFlight.Add(-1)
		// Long enough that two calls sent together overlap unless one waits.
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{}"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`)
	}))
	defer srv.Close()
	mainCfg := config.LLM{BaseURL: srv.URL, Model: "m", Timeout: 5 * time.Second, MaxConcurrency: 1}
	verify := mainCfg
	verify.BaseURL, verify.Model = "", "v" // unset: the main endpoint
	model := llm.New(mainCfg, nil)
	verifier := verifierFor(config.Worker{LLM: mainCfg, Verify: verify}, model)
	var tokens atomic.Int32
	model.OnUsage = func(p, c int) { tokens.Add(int32(p + c)) }

	var wg sync.WaitGroup
	for _, c := range []*llm.Client{model, verifier} {
		wg.Go(func() {
			if _, err := c.Complete(context.Background(), "s", "u", nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if overlapped.Load() {
		t.Error("two calls reached the server at once, want one at a time (LLM_MAX_CONCURRENCY 1)")
	}
	if tokens.Load() != 10 {
		t.Errorf("tokens counted = %d, want 10 (both calls)", tokens.Load())
	}
}

// Only a missing table (42P01) means the schema is not migrated; a refused
// connection or another database error must not be told to migrate.
func TestNotMigrated(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		hint bool
	}{
		{"undefined table", fmt.Errorf("load version: %w", &pgconn.PgError{Code: "42P01", Message: `relation "load_version" does not exist`}), true},
		{"permission denied", &pgconn.PgError{Code: "42501", Message: "permission denied for table load_version"}, false},
		{"connection refused", fmt.Errorf("ping database: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), false},
	} {
		got := notMigrated(tc.err)
		if !errors.Is(got, tc.err) {
			t.Errorf("%s: %v does not wrap the original error", tc.name, got)
		}
		if strings.Contains(got.Error(), "make migrate") != tc.hint {
			t.Errorf("%s: %q, want hint %v", tc.name, got, tc.hint)
		}
	}
}
