package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"cvetriage/internal/config"
)

func TestPickEndpoint(t *testing.T) {
	list := func(body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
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
