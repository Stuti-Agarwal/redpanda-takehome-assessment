package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
	"cvetriage/internal/llm"
	"cvetriage/internal/worker"
)

func TestPickEndpoint(t *testing.T) {
	list := func(body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		t.Cleanup(s.Close)
		return s.URL + "/v1"
	}
	serving := list(`{"data":[{"id":"m"}]}`)
	other := list(`{"data":[{"id":"x"}]}`)
	down := "http://127.0.0.1:1/v1"
	const fallback = "http://bundled/v1"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, c := range map[string]struct{ url, fallback, wantURL, wantModel string }{
		"no fallback: used as is, even down":     {down, "", down, "m"},
		"preferred lists the model":              {serving, fallback, serving, "m"},
		"preferred down: fallback and its model": {down, fallback, fallback, "m-text"},
		"preferred lacks the model: fallback":    {other, fallback, fallback, "m-text"},
	} {
		cfg := config.Worker{LLM: config.LLM{BaseURL: c.url, Model: "m"}, FallbackURL: c.fallback, FallbackModel: "m-text"}
		if got := pickEndpoint(context.Background(), cfg, log); got.BaseURL != c.wantURL || got.Model != c.wantModel {
			t.Errorf("%s: got %s %s, want %s %s", name, got.BaseURL, got.Model, c.wantURL, c.wantModel)
		}
	}
}

func TestCheckContext(t *testing.T) {
	// A fake Ollama that runs every model it loads with a ctx-token context.
	server := func(ctx string, loads *int) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/generate":
				*loads++
			case "/api/ps":
				_, _ = io.WriteString(w, `{"models":[{"name":"other:latest","context_length":131072},{"name":"m:latest","context_length":`+ctx+`}]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(s.Close)
		return s.URL + "/v1"
	}
	for name, c := range map[string]struct {
		ctx     string
		min     int
		wantErr bool
		loads   int
	}{
		"off: nothing asked":      {"4096", 0, false, 0},
		"host at its 4k default":  {"4096", 8192, true, 1},
		"host set to the bundled": {"8192", 8192, false, 1},
	} {
		loads := 0
		err := checkContext(context.Background(), config.LLM{BaseURL: server(c.ctx, &loads), Model: "m", Timeout: time.Second}, c.min)
		if (err != nil) != c.wantErr || loads != c.loads {
			t.Errorf("%s: err %v, loads %d; want error %v, loads %d", name, err, loads, c.wantErr, c.loads)
		}
	}
	if err := checkContext(context.Background(), config.LLM{BaseURL: "http://127.0.0.1:1/v1", Model: "m", Timeout: time.Second}, 8192); err == nil {
		t.Error("an unreachable server passed the check")
	}
}

// runner records the model of the endpoint each record ran on.
type runner struct {
	model string
	ran   *[]string
}

func (r runner) Run(context.Context, cve.Record) (cve.Result, bool, error) {
	*r.ran = append(*r.ran, r.model)
	return cve.Result{}, false, nil
}

func TestFailoverMovesOnceWhenMainBreakerOpens(t *testing.T) {
	ep := func(model string) *endpoint {
		b := &llm.Breaker{Failures: 1, Cooldown: time.Hour}
		c := config.LLM{BaseURL: "http://127.0.0.1:1/v1", Model: model}
		return &endpoint{cfg: c, breaker: b, model: llm.New(c, b)}
	}
	open := func(e *endpoint) {
		_ = e.breaker.Do(context.Background(), func(context.Context) error { return errors.New("refused") })
	}
	ctx := context.Background()

	// No fallback: an open breaker keeps main.
	alone := &failover{main: ep("m"), onMove: func(_, _ config.LLM) { t.Error("moved with no fallback") }}
	open(alone.main)
	if alone.now() != alone.main {
		t.Error("no fallback: left main")
	}

	var moves atomic.Int32
	f := &failover{main: ep("m"), fallback: ep("m-text"), onMove: func(from, to config.LLM) {
		moves.Add(1)
		if from.Model != "m" || to.Model != "m-text" {
			t.Errorf("moved %s -> %s", from.Model, to.Model)
		}
	}}
	var ran []string
	p := pipelines{f: f, by: map[*endpoint]worker.Runner{f.main: runner{"m", &ran}, f.fallback: runner{"m-text", &ran}}}
	_, _, _ = p.Run(ctx, cve.Record{})
	open(f.main)
	// Every partition asks at once: exactly one moves.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := f.wait(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	_, _, _ = p.Run(ctx, cve.Record{})
	// The fallback's own breaker opening does not move again, nor back.
	open(f.fallback)
	_, _, _ = p.Run(ctx, cve.Record{})
	if got := strings.Join(ran, ","); got != "m,m-text,m-text" || moves.Load() != 1 {
		t.Errorf("records ran on %s with %d moves; want m,m-text,m-text and 1", got, moves.Load())
	}
}
