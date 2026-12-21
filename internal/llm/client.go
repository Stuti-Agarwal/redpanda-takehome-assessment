// Client for any OpenAI-compatible endpoint (Ollama by default): Complete posts to /chat/completions with temperature 0 and a JSON schema.
// Ping for readiness; Wait holds callers while the breaker is open and closes it once a canary completion is answered. Request timeout and max tokens from config.
// classify maps 400, 413 and 422 to permanent errors and every other status and network failure to transient ones.
// Hold tells the worker whether a failed record waits for the server; after a 5xx it sends a canary to tell a down server from a record that crashes it.

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/retry"
)

// maxResponseBytes caps how much of a model response is read. A structured
// answer is a few kilobytes; anything larger is a fault, not an answer.
const maxResponseBytes = 1 << 20

// Client calls one model on one endpoint.
type Client struct {
	cfg     config.LLM
	http    *http.Client
	breaker *Breaker
	// slots bounds the calls in flight. One local model serves a few calls
	// at a time; without a bound every partition's call queues inside the
	// server and each one's timeout runs while it waits. nil means no bound.
	slots chan struct{}
	// Yield, when set, is called once a call holds its slot, just before it
	// is sent, and blocks while another lane has first claim on the model;
	// it returns an error only when ctx ends. Its time counts as slot wait.
	Yield func(ctx context.Context) error
	// OnWait, when set, is told how long each call waited for a slot.
	OnWait func(time.Duration)
	// OnUsage, when set, is told the tokens the server billed for each
	// answered call. A server that reports no usage reports zeros.
	OnUsage func(prompt, completion int)
	// OnCanary, when set, is told whether each canary Hold sent was answered.
	OnCanary func(ok bool)
	// main, set by For, is the client whose calls this one makes as its own.
	main *Client
}

// New returns a Client. breaker may be shared between clients that talk to
// the same server, and may be nil for one-off tools.
func New(cfg config.LLM, breaker *Breaker) *Client {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	c := &Client{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout}, breaker: breaker}
	if cfg.MaxConcurrency > 0 {
		c.slots = make(chan struct{}, cfg.MaxConcurrency)
	}
	return c
}

// For returns a client for cfg's model on c's endpoint. It shares c's slots,
// breaker and hooks, so calls to both models together stay within the
// endpoint's MaxConcurrency, one outage opens one breaker, and every token is
// counted. Its calls read c at call time, so a hook set on c after For (say
// one that makes calls wait for another lane) applies to them too.
// Hooks set on the returned client itself are not used: set them on c.
func (c *Client) For(cfg config.LLM) *Client {
	d := *c
	d.cfg = cfg
	d.cfg.BaseURL = c.cfg.BaseURL
	d.main = c
	return &d
}

// Model returns the model name, recorded on every result.
func (c *Client) Model() string { return c.cfg.Model }

type chatRequest struct {
	Model           string          `json:"model"`
	Messages        []chatMessage   `json:"messages"`
	Temperature     *float64        `json:"temperature,omitempty"`
	MaxTokens       int             `json:"max_tokens,omitempty"`
	MaxCompletion   int             `json:"max_completion_tokens,omitempty"`
	ResponseFormat  *responseFormat `json:"response_format,omitempty"`
	ReasoningEffort string          `json:"reasoning_effort,omitempty"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type responseFormat struct {
	Type       string     `json:"type"`
	JSONSchema jsonSchema `json:"json_schema"`
}

type jsonSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Complete sends one system and one user message and returns the model's
// text. schema, when given, asks the server to constrain the output to that
// JSON schema. The caller still validates the text: a schema guarantees
// shape, not truth, and not every server enforces it.
//
// The returned error is about the call (network, HTTP status), never about
// the content of the answer.
func (c *Client) Complete(ctx context.Context, system, user string, schema []byte) (string, error) {
	if c.main != nil {
		d := *c.main
		d.cfg = c.cfg
		return d.Complete(ctx, system, user, schema)
	}
	req := chatRequest{
		Model:           c.cfg.Model,
		Messages:        []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		ReasoningEffort: c.cfg.ReasoningEffort,
	}
	if !c.cfg.OmitTemperature {
		req.Temperature = new(float64) // 0: the same input should give the same answer
	}
	if c.cfg.MaxTokensField == "max_completion_tokens" {
		req.MaxCompletion = c.cfg.MaxTokens
	} else {
		req.MaxTokens = c.cfg.MaxTokens
	}
	if len(schema) > 0 {
		req.ResponseFormat = &responseFormat{Type: "json_schema", JSONSchema: jsonSchema{Name: "answer", Strict: true, Schema: schema}}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return "", retry.Permanent(fmt.Errorf("encode model request: %w", err))
	}

	// Wait for a slot, then yield, before the breaker and the HTTP timeout
	// start, so time spent queueing is neither a failure nor part of the call.
	// Yield comes last so its answer is fresh when the call is sent; holding
	// this client's slot meanwhile only queues this lane's own calls.
	start := time.Now()
	if c.slots != nil {
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if c.Yield != nil {
		if err := c.Yield(ctx); err != nil {
			return "", err
		}
	}
	if c.slots != nil && c.OnWait != nil {
		c.OnWait(time.Since(start))
	}

	var text string
	call := func(ctx context.Context) error {
		var err error
		text, err = c.post(ctx, body)
		return err
	}
	if c.breaker != nil {
		err = c.breaker.Do(ctx, call)
	} else {
		err = call(ctx)
	}
	return text, err
}

func (c *Client) post(ctx context.Context, body []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", retry.Permanent(fmt.Errorf("build model request: %w", err))
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", serverDown(fmt.Errorf("model call: %w", err))
	}
	defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", serverDown(fmt.Errorf("read model response: %w", err))
	}
	if err := classify(resp.StatusCode, raw); err != nil {
		if u, ok := err.(unavailable); ok {
			u.url = c.cfg.BaseURL
			return "", u
		}
		return "", err
	}
	var out chatResponse
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		// The server answered 200 with something that is not a completion.
		// Retrying may help (a proxy hiccup), so this stays transient.
		return "", errors.New("model response was not a chat completion")
	}
	if c.OnUsage != nil {
		c.OnUsage(out.Usage.PromptTokens, out.Usage.CompletionTokens)
	}
	return out.Choices[0].Message.Content, nil
}

// Ping reports whether the endpoint answers and has the configured model.
// Listing models is cheap and does not load one. Checking for the model
// matters at startup: a local server can be up for minutes before its model
// has finished downloading, and calls made in that window all fail.
func (c *Client) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/models", nil)
	if err != nil {
		return err
	}
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("model ping: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // read only: a close error loses nothing
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("model ping: status %d", resp.StatusCode)
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return errors.New("model ping: response was not a model list")
	}
	for _, m := range list.Data {
		// Ollama lists "name:latest" for a model asked for as "name".
		if m.ID == c.cfg.Model || m.ID == c.cfg.Model+":latest" {
			return nil
		}
	}
	return fmt.Errorf("model ping: model %q is not available on the endpoint yet", c.cfg.Model)
}

// classify turns an HTTP status into nil, a transient error or a permanent
// one. Only 400, 413 and 422 say the request itself is wrong (malformed, too
// large, or invalid), so it fails the same way again: those are permanent.
// Every other status is about the endpoint and passes with time: a rate limit
// or a spent quota (429, or 402 from a provider out of credits), a server
// error, a 404 while a local model downloads, a bad key or a proxy that
// refuses us (401, 403). Treated as permanent, any of these dead-letters
// every record within seconds; transient, it opens the breaker and the
// records wait until a canary completion is answered (Wait).
//
// Every transient status is also marked Unavailable. Ollama answers 500 both
// when its runner crashed ("llama-server process no longer running") and for
// some faults a request causes; the body cannot tell them apart reliably, so
// Hold sends a canary to decide.
func classify(status int, body []byte) error {
	if status == http.StatusOK {
		return nil
	}
	// The body can echo the prompt, so only a short prefix is kept.
	msg := strings.TrimSpace(string(body[:min(len(body), 200)]))
	err := fmt.Errorf("model call: status %d: %s", status, msg)
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		// Ollama: "the prompt is longer than the context length"; OpenAI: "maximum context length".
		if strings.Contains(string(body), "context length") {
			err = fmt.Errorf("%w: %w", ErrContextLength, err)
		}
		return retry.Permanent(err)
	}
	return unavailable{error: err, status: status}
}

// ErrContextLength marks a refused prompt longer than the model's context.
// Sent again it fails the same way, so the pipeline stores it as
// extraction_failed instead of returning the error.
var ErrContextLength = errors.New("prompt longer than the model's context")

// unavailable marks an error that is about the model server, not the request.
type unavailable struct {
	error
	status int    // the HTTP status; 0 for a transport failure
	url    string // the endpoint that answered with status, for Hold
}

func (u unavailable) Unwrap() error { return u.error }

// serverDown marks a transport failure (refused, reset, cut off) as
// unavailable. A timeout is left unmarked: a slow call can be the record's own
// size, and a server that hangs on every call still opens the breaker.
func serverDown(err error) error {
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return err
	}
	return unavailable{error: err}
}

// Unavailable reports whether err says the model server cannot answer right
// now (breaker open, connection failed, a 5xx or another endpoint status), as
// opposed to a bad request or a bad answer. The worker holds such a record
// instead of dead-lettering it.
func Unavailable(err error) bool {
	_, ok := errors.AsType[unavailable](err)
	return ok || errors.Is(err, ErrOpen)
}

// blameAfter is how many tries a record gets before a 5xx is blamed on it.
// The first 500 can be a runner crash unrelated to the record; a second, with
// the server answering a canary right after, implicates the record. So 2 is a
// rule, not a tuned figure: the fewest tries that can show the 500 repeats.
const blameAfter = 2

// Hold reports whether a record whose handling failed with err should wait
// for the model server (true) or go to the dead-letter topic, and returns err
// with the reason. attempts is how many times the record has been tried.
//
// After a 5xx it sends a canary, the smallest call the client makes. If the
// server does not answer that either, it is down and the record waits. If it
// does, the record is the cause and is dead-lettered once it has had
// blameAfter tries. Every other status keeps its classification: a 4xx other
// than 400, 413 and 422 is about the endpoint, and a canary would get it too.
//
// The breaker is checked as well as the error: another partition's probe can
// close it between this record's refusal and the check.
//
// A 5xx from another endpoint (the one the worker moved away from while the
// record ran) is held without a canary: this endpoint's answer says nothing
// about it, so the record is tried here.
func (c *Client) Hold(ctx context.Context, err error, attempts int) (bool, error) {
	if u, ok := errors.AsType[unavailable](err); !ok || u.status < 500 {
		return Unavailable(err) || c.breaker != nil && c.breaker.Open(), err
	} else if u.url != c.cfg.BaseURL {
		return true, fmt.Errorf("%w (from %s, not %s: trying the record here)", err, u.url, c.cfg.BaseURL)
	}
	cerr := c.canary(ctx)
	if c.OnCanary != nil {
		c.OnCanary(cerr == nil)
	}
	switch {
	case cerr != nil:
		return true, fmt.Errorf("%w (canary failed too, so the server is down: %v)", err, cerr)
	case attempts < blameAfter:
		return true, fmt.Errorf("%w (canary answered, trying the record once more)", err)
	}
	return false, fmt.Errorf("%w (canary answered after %d tries, so this record makes the model server fail)", err, attempts)
}

// canary sends the smallest completion the client makes. It skips the
// breaker: the failure it checks on may have opened it.
func (c *Client) canary(ctx context.Context) error {
	bare := *c
	bare.breaker = nil
	_, err := bare.Complete(ctx, "Answer with one word.", "Say ok.", nil)
	return err
}

// Wait returns at once while the breaker is closed. While it is open it
// sends a canary every cooldown and closes the breaker once one is answered.
// Ping would not do: an endpoint out of quota, or whose runner keeps
// crashing, still lists its models, so the breaker would close, the held
// records would fail again, and after their outage rounds be dead-lettered.
func (c *Client) Wait(ctx context.Context) error {
	if c.breaker == nil {
		return ctx.Err()
	}
	return c.breaker.Wait(ctx, c.canary)
}

// Reason names the kind of failure err is, from a fixed set for a metric
// label: timeout (the call or its context ran out of time), rate_limit
// (429), 5xx, or other (refused connection, breaker open, another status, an
// answer that is not a completion).
func Reason(err error) string {
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return "timeout"
	}
	if u, ok := errors.AsType[unavailable](err); ok && u.status == http.StatusTooManyRequests {
		return "rate_limit"
	} else if ok && u.status >= 500 {
		return "5xx"
	}
	return "other"
}
