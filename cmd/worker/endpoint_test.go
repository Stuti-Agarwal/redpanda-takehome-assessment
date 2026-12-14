package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"cvetriage/internal/config"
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
