package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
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

// checkContext refuses a model server that runs c.Model with a context smaller
// than min tokens. FETCH_MAX_CHARS sizes the prompts for the bundled server's
// context; Ollama refuses a longer prompt with status 400, which dead-letters
// the record (#19's host run at Ollama's 4096 default: 3 of 5). Ollama reports a
// model's context only while it is loaded (/api/ps), so a generate request with
// no prompt loads it first, with the server's own default, as the worker's calls
// get. min <= 0 turns the check off, for an endpoint that is not Ollama.
func checkContext(ctx context.Context, c config.LLM, min int) error {
	if min <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	root := strings.TrimSuffix(c.BaseURL, "/v1")
	load, _ := json.Marshal(map[string]string{"model": c.Model})
	if _, err := ollamaCall(ctx, c, http.MethodPost, root+"/api/generate", load); err != nil {
		return fmt.Errorf("LLM_MIN_CONTEXT: loading %s: %w", c.Model, err)
	}
	raw, err := ollamaCall(ctx, c, http.MethodGet, root+"/api/ps", nil)
	if err != nil {
		return fmt.Errorf("LLM_MIN_CONTEXT: %w", err)
	}
	var ps struct {
		Models []struct {
			Name          string `json:"name"`
			ContextLength int    `json:"context_length"`
		} `json:"models"`
	}
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("LLM_MIN_CONTEXT: %s/api/ps: %w", root, err)
	}
	for _, m := range ps.Models {
		if m.Name != c.Model && m.Name != c.Model+":latest" {
			continue
		}
		if m.ContextLength < min {
			return fmt.Errorf("%s runs %s with a %d-token context, below LLM_MIN_CONTEXT=%d: "+
				"restart that Ollama with OLLAMA_CONTEXT_LENGTH=%d (README, Which model server)", root, c.Model, m.ContextLength, min, min)
		}
		return nil
	}
	return fmt.Errorf("LLM_MIN_CONTEXT: %s/api/ps does not list %s as loaded", root, c.Model)
}

// maxOllamaBytes caps what is read of an answer: /api/ps lists a few hundred
// bytes per loaded model. It is the cap llm.Client puts on a model answer.
const maxOllamaBytes = 1 << 20

// ollamaCall sends one request to Ollama's native API and returns the body of a
// 200 answer.
func ollamaCall(ctx context.Context, c config.LLM, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOllamaBytes))
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	return raw, err
}
