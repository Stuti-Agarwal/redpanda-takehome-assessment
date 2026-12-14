package main

import (
	"context"
	"log/slog"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/llm"
)

// pingTimeout bounds the check of the preferred endpoint at start. It is the
// timeout docker-compose.yml's healthcheck gives the bundled Ollama for the same
// model listing (`ollama list`): a server that cannot list its models in that
// time counts as down there too.
const pingTimeout = 5 * time.Second

// pickEndpoint returns the model endpoint the worker uses for its whole run:
// cfg.LLM when it lists cfg.LLM.Model, else cfg.LLM pointed at the fallback URL
// and model. The fallback is not checked: it is the bundled server, whose model
// model-pull put there before the workers start. Chosen once: a chosen endpoint
// that goes away later holds records behind the breaker, as a single one does.
func pickEndpoint(ctx context.Context, cfg config.Worker, log *slog.Logger) config.LLM {
	c := cfg.LLM
	if cfg.FallbackURL == "" {
		log.Info("model endpoint chosen", "url", c.BaseURL, "model", c.Model, "reason", "no fallback set")
		return c
	}
	pctx, cancel := context.WithTimeout(ctx, pingTimeout)
	err := llm.New(c, nil).Ping(pctx)
	cancel()
	if err == nil {
		log.Info("model endpoint chosen", "url", c.BaseURL, "model", c.Model, "reason", "it lists the model")
		return c
	}
	log.Warn("model endpoint chosen", "url", cfg.FallbackURL, "model", cfg.FallbackModel,
		"reason", "fallback: "+c.BaseURL+" did not answer for "+c.Model, "err", err)
	c.BaseURL, c.Model = cfg.FallbackURL, cfg.FallbackModel
	return c
}
