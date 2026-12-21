// Complete against an httptest server: request shape, schema passed through, auth header and reasoning_effort only when set.
// Status-code classification table (a 404 while a model downloads is transient) and Ping.
// MaxConcurrency bounds the calls in flight and a cancelled waiter gives up without calling; Yield runs once the slot is taken.
// Breaker opens, rejects while open, stays open on a failed probe and closes after a successful one; a 429 opens it and Wait needs an answered completion.
// Hold holds a 5xx another endpoint gave without blaming the record.

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/retry"
)

// server records the last request and answers with the given status and body.
type server struct {
	*httptest.Server
	status int
	body   string
	path   string
	auth   string
	req    map[string]any
	calls  int
}

func newServer(t *testing.T, status int, body string) *server {
	t.Helper()
	s := &server{status: status, body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls++
		s.path, s.auth, s.req = r.Method+" "+r.URL.Path, r.Header.Get("Authorization"), nil
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &s.req)
		w.WriteHeader(s.status)
		_, _ = io.WriteString(w, s.body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) cfg() config.LLM {
	return config.LLM{BaseURL: s.URL + "/v1/", Model: "qwen3.5:4b", Timeout: 5 * time.Second, MaxTokens: 512}
}

const completion = `{"choices":[{"message":{"role":"assistant","content":"{\"ok\":true}"}}]}`

func TestCompleteRequestShape(t *testing.T) {
	s := newServer(t, 200, completion)
	schema := `{"type":"object","properties":{"ok":{"type":"boolean"}}}`

	got, err := New(s.cfg(), nil).Complete(context.Background(), "be brief", "hello", []byte(schema))
	if err != nil || got != `{"ok":true}` {
		t.Fatalf("Complete = %q, %v", got, err)
	}
	if s.path != "POST /v1/chat/completions" {
		t.Errorf("request went to %s", s.path)
	}
	if s.auth != "" {
		t.Errorf("Authorization sent without a key: %q", s.auth)
	}
	want := map[string]any{
		"model": "qwen3.5:4b", "temperature": 0.0, "max_tokens": 512.0,
		"messages": []any{
			map[string]any{"role": "system", "content": "be brief"},
			map[string]any{"role": "user", "content": "hello"},
		},
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": "answer", "strict": true,
			"schema": map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}},
		}},
	}
	gotJSON, _ := json.Marshal(s.req)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Errorf("request body:\n%s\nwant:\n%s", gotJSON, wantJSON)
	}

	// Optional parts appear only when configured.
	cfg := s.cfg()
	cfg.APIKey, cfg.ReasoningEffort = "sk-test", "none"
	if _, err := New(cfg, nil).Complete(context.Background(), "s", "u", nil); err != nil {
		t.Fatal(err)
	}
	if s.auth != "Bearer sk-test" || s.req["reasoning_effort"] != "none" {
		t.Errorf("auth %q, reasoning_effort %v", s.auth, s.req["reasoning_effort"])
	}
	if _, present := s.req["response_format"]; present {
		t.Error("response_format sent without a schema")
	}
}

func TestCompleteErrors(t *testing.T) {
	for name, c := range map[string]struct {
		status    int
		body      string
		permanent bool
		down      bool // Unavailable: the worker holds the record
	}{
		"rate limited":                 {429, "slow down", false, true},
		"server error":                 {500, "oops", false, true},
		"runner crashed":               {500, `{"error":"llama-server process no longer running: -1 "}`, false, true},
		"gateway error":                {503, "", false, true},
		"model still downloading":      {404, `{"error":"model 'qwen3.5:4b' not found"}`, false, true},
		"bad request":                  {400, "schema too deep", true, false},
		"request too large":            {413, "", true, false},
		"request invalid":              {422, "", true, false},
		"out of credits":               {402, "insufficient credits", false, true},
		"bad key":                      {401, "unauthorized", false, true},
		"refused by a proxy":           {403, "", false, true},
		"200 that is not a completion": {200, "<html>proxy error</html>", false, false},
		"200 with no choices":          {200, `{"choices":[]}`, false, false},
	} {
		s := newServer(t, c.status, c.body)
		_, err := New(s.cfg(), nil).Complete(context.Background(), "s", "u", nil)
		if err == nil || retry.IsPermanent(err) != c.permanent || Unavailable(err) != c.down {
			t.Errorf("%s: err = %v, permanent = %v, unavailable = %v; want %v, %v",
				name, err, retry.IsPermanent(err), Unavailable(err), c.permanent, c.down)
		}
	}
	// The error keeps only a short prefix of the body, which can echo the prompt.
	if err := classify(500, []byte(strings.Repeat("x", 5000))); len(err.Error()) > 300 {
		t.Errorf("error message is %d bytes long", len(err.Error()))
	}
	// An endpoint that is not there at all is transient too.
	cfg := config.LLM{BaseURL: "http://127.0.0.1:1", Model: "m", Timeout: time.Second}
	if _, err := New(cfg, nil).Complete(context.Background(), "s", "u", nil); err == nil || retry.IsPermanent(err) {
		t.Errorf("connection refused: err = %v, want a transient error", err)
	} else if !Unavailable(err) {
		t.Errorf("connection refused: err = %v, want Unavailable", err)
	} else if Reason(err) != "other" {
		t.Errorf("connection refused: reason %q, want other", Reason(err))
	}
	// A timeout is not marked: the call may be slow because of the record.
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(200 * time.Millisecond) }))
	t.Cleanup(slow.Close)
	cfg.BaseURL, cfg.Timeout = slow.URL, 20*time.Millisecond
	if _, err := New(cfg, nil).Complete(context.Background(), "s", "u", nil); err == nil || Unavailable(err) {
		t.Errorf("timeout: err = %v, want a transient error that is not Unavailable", err)
	} else if Reason(err) != "timeout" {
		t.Errorf("timeout: reason %q, want timeout", Reason(err))
	}
	// Reason labels the verify failure metric.
	for status, want := range map[int]string{429: "rate_limit", 500: "5xx", 503: "5xx", 404: "other", 400: "other"} {
		if got := Reason(classify(status, nil)); got != want {
			t.Errorf("status %d: reason %q, want %q", status, got, want)
		}
	}
	if Reason(context.DeadlineExceeded) != "timeout" || Reason(ErrOpen) != "other" {
		t.Errorf("deadline: %q, breaker open: %q", Reason(context.DeadlineExceeded), Reason(ErrOpen))
	}
	if !Unavailable(ErrOpen) {
		t.Error("ErrOpen must be Unavailable")
	}
}

func TestPing(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		ok     bool
	}{
		"model listed":              {200, `{"data":[{"id":"other"},{"id":"qwen3.5:4b"}]}`, true},
		"model not there yet":       {200, `{"data":[{"id":"other"}]}`, false},
		"no models":                 {200, `{"data":[]}`, false},
		"server error":              {500, "", false},
		"not a model list":          {200, "<html>", false},
		"similar name is not a hit": {200, `{"data":[{"id":"qwen3.5:4b-instruct"}]}`, false},
	} {
		s := newServer(t, c.status, c.body)
		if err := New(s.cfg(), nil).Ping(context.Background()); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", name, err)
		}
		if s.path != "GET /v1/models" {
			t.Errorf("%s: ping went to %s", name, s.path)
		}
	}
	// Ollama lists "name:latest" for a model asked for as "name".
	s := newServer(t, 200, `{"data":[{"id":"llama:latest"}]}`)
	cfg := s.cfg()
	cfg.Model = "llama"
	if err := New(cfg, nil).Ping(context.Background()); err != nil {
		t.Errorf(":latest alias: %v", err)
	}
}

func TestBreaker(t *testing.T) {
	var changes []bool
	b := &Breaker{Failures: 2, Cooldown: time.Millisecond, OnChange: func(open bool) { changes = append(changes, open) }}
	ctx := context.Background()
	down := errors.New("connection refused")
	calls := 0
	fail := func(context.Context) error { calls++; return down }
	ok := func(context.Context) error { calls++; return nil }

	// Permanent errors and a success in between do not open it.
	_ = b.Do(ctx, fail)
	_ = b.Do(ctx, func(context.Context) error { return retry.Permanent(errors.New("bad request")) })
	_ = b.Do(ctx, func(context.Context) error { return retry.Permanent(errors.New("bad request")) })
	_ = b.Do(ctx, ok)
	_ = b.Do(ctx, fail)
	if b.Open() {
		t.Fatal("opened without two consecutive transient failures")
	}
	// A caller that gave up is not a failing model.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_ = b.Do(cancelled, fail)
	if b.Open() {
		t.Fatal("a cancelled call counted as a failure")
	}

	if err := b.Do(ctx, fail); !errors.Is(err, down) || !b.Open() {
		t.Fatalf("second consecutive failure: err %v, open %v", err, b.Open())
	}
	calls = 0
	if err := b.Do(ctx, ok); !errors.Is(err, ErrOpen) || calls != 0 {
		t.Errorf("open breaker: err %v, calls %d; want ErrOpen and no call", err, calls)
	}
	if retry.IsPermanent(ErrOpen) {
		t.Error("ErrOpen must be transient, or records are dead-lettered during an outage")
	}

	// Wait probes until one succeeds: two failed probes keep it open.
	probes := 0
	err := b.Wait(ctx, func(context.Context) error {
		if probes++; probes < 3 {
			return down
		}
		return nil
	})
	if err != nil || probes != 3 || b.Open() {
		t.Errorf("Wait: err %v, probes %d, open %v", err, probes, b.Open())
	}
	if err := b.Do(ctx, ok); err != nil {
		t.Errorf("closed breaker refused a call: %v", err)
	}
	// The count restarts after closing: one failure does not reopen it.
	_ = b.Do(ctx, fail)
	if b.Open() {
		t.Error("reopened after a single failure")
	}
	if len(changes) != 2 || !changes[0] || changes[1] {
		t.Errorf("state changes reported: %v, want [true false]", changes)
	}
}

func TestBreakerWait(t *testing.T) {
	b := &Breaker{Failures: 1, Cooldown: time.Hour}
	// Closed: returns at once without probing.
	if err := b.Wait(context.Background(), func(context.Context) error { t.Error("probed while closed"); return nil }); err != nil {
		t.Errorf("Wait on a closed breaker: %v", err)
	}
	// Open: gives up when the context ends.
	_ = b.Do(context.Background(), func(context.Context) error { return errors.New("down") })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := b.Wait(ctx, func(context.Context) error { return nil }); !errors.Is(err, context.DeadlineExceeded) || !b.Open() {
		t.Errorf("Wait: err %v, open %v", err, b.Open())
	}
}

// The client and breaker together: after the breaker opens, no request
// reaches the server.
func TestClientStopsCallingWhenOpen(t *testing.T) {
	s := newServer(t, 503, "loading")
	c := New(s.cfg(), &Breaker{Failures: 2, Cooldown: time.Hour})
	for range 5 {
		_, _ = c.Complete(context.Background(), "s", "u", nil)
	}
	if s.calls != 2 {
		t.Errorf("server saw %d calls, want 2", s.calls)
	}
}

// A spent quota: completions get 429 while /models still answers. One 429
// opens the breaker, and Wait closes it only once a completion is answered,
// so the held record's next try succeeds instead of failing again (and, after
// its outage rounds, being dead-lettered).
func TestQuotaOutageWaitsForACompletion(t *testing.T) {
	var completions atomic.Int32
	const refused = 3 // the record's call and the first two canaries
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_, _ = io.WriteString(w, `{"data":[{"id":"qwen3.5:4b"}]}`)
			return
		}
		if completions.Add(1) <= refused {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"quota exceeded"}`)
			return
		}
		_, _ = io.WriteString(w, completion)
	}))
	t.Cleanup(s.Close)
	cfg := config.LLM{BaseURL: s.URL + "/v1", Model: "qwen3.5:4b", Timeout: 5 * time.Second}
	b := &Breaker{Failures: 3, Cooldown: time.Millisecond}
	c := New(cfg, b)
	ctx := context.Background()

	if _, err := c.Complete(ctx, "s", "u", nil); !Unavailable(err) || !b.Open() {
		t.Fatalf("429: err %v, open %v; want unavailable and the breaker open", err, b.Open())
	}
	if c.Ping(ctx) != nil {
		t.Fatal("the stub's /models should answer, as a quota-limited endpoint's does")
	}
	if err := c.Wait(ctx); err != nil || b.Open() {
		t.Fatalf("Wait: err %v, open %v", err, b.Open())
	}
	if _, err := c.Complete(ctx, "s", "u", nil); err != nil {
		t.Errorf("first try after Wait: %v, want an answer", err)
	}
	if n := completions.Load(); n != refused+2 {
		t.Errorf("server saw %d completions, want %d (refused, one answered canary, the record)", n, refused+2)
	}
}

func TestMaxConcurrencyBoundsCallsInFlight(t *testing.T) {
	var inFlight, peak, calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		_, _ = io.WriteString(w, completion)
	}))
	defer srv.Close()
	breaker := &Breaker{Failures: 1, Cooldown: time.Hour}
	c := New(config.LLM{BaseURL: srv.URL, Model: "m", Timeout: 5 * time.Second, MaxTokens: 8, MaxConcurrency: 2}, breaker)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := c.Complete(context.Background(), "s", "u", nil); err != nil {
				t.Error(err)
			}
		})
	}
	// Both slots are taken and held; a caller that gives up while waiting
	// returns its context's error, never reaches the server and is not a
	// failure for the breaker.
	for inFlight.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.Complete(ctx, "s", "u", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled waiter: err = %v, want deadline exceeded", err)
	}
	if breaker.Open() {
		t.Error("a caller that gave up waiting opened the breaker")
	}
	close(release)
	wg.Wait()
	if peak.Load() != 2 {
		t.Errorf("peak calls in flight = %d, want exactly the cap of 2", peak.Load())
	}
	if calls.Load() != 10 {
		t.Errorf("server saw %d calls, want 10 (the cancelled waiter must not call)", calls.Load())
	}
}

// Yield runs after the slot is taken, so this lane's other calls queue
// behind the check instead of passing it early and being sent once the slot
// frees; a call that gives up while held never reaches the server or the
// breaker.
func TestYieldRunsInsideTheSlot(t *testing.T) {
	s := newServer(t, 200, completion)
	cfg := s.cfg()
	cfg.MaxConcurrency = 1
	breaker := &Breaker{Failures: 1, Cooldown: time.Hour}
	c := New(cfg, breaker)
	c.Yield = func(ctx context.Context) error {
		if len(c.slots) != 1 {
			t.Error("Yield ran before the call took its slot")
		}
		return ctx.Err()
	}
	if _, err := c.Complete(context.Background(), "s", "u", nil); err != nil || s.calls != 1 {
		t.Fatalf("yield passed: err %v, calls %d; want nil, 1", err, s.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Complete(ctx, "s", "u", nil); !errors.Is(err, context.Canceled) || s.calls != 1 || breaker.Open() {
		t.Errorf("cancelled while held: err %v, calls %d, breaker open %v; want Canceled, 1, false", err, s.calls, breaker.Open())
	}
}

func TestHostedRequestSwitchesAndUsage(t *testing.T) {
	s := newServer(t, 200, `{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":120,"completion_tokens":30}}`)
	cfg := s.cfg()
	cfg.MaxTokensField, cfg.OmitTemperature = "max_completion_tokens", true
	c := New(cfg, nil)
	var in, out int
	c.OnUsage = func(p, n int) { in, out = in+p, out+n }
	if _, err := c.Complete(context.Background(), "s", "u", nil); err != nil {
		t.Fatal(err)
	}
	if s.req["max_completion_tokens"] != 512.0 {
		t.Errorf("max_completion_tokens = %v", s.req["max_completion_tokens"])
	}
	for _, absent := range []string{"max_tokens", "temperature", "reasoning_effort"} {
		if _, present := s.req[absent]; present {
			t.Errorf("%s was sent", absent)
		}
	}
	if in != 120 || out != 30 {
		t.Errorf("usage = %d in, %d out", in, out)
	}
}

// A 5xx from the endpoint the worker moved away from is not blamed on the
// record because the new endpoint answers the canary: it is held, to be tried
// there. The new endpoint's own 5xx still is.
func TestHoldDoesNotBlameAnotherEndpoints5xx(t *testing.T) {
	ctx := context.Background()
	crash := `{"error":"llama-server process no longer running"}`
	old := newServer(t, http.StatusInternalServerError, crash)
	_, err := New(old.cfg(), nil).Complete(ctx, "s", "u", nil)
	up := newServer(t, http.StatusOK, completion)
	if hold, herr := New(up.cfg(), nil).Hold(ctx, err, 5); !hold || up.calls != 0 {
		t.Errorf("another endpoint's 5xx: hold %v, canaries %d, err %v; want held with no canary", hold, up.calls, herr)
	}
	// Its own 5xx: the canary decides, as before.
	own := newServer(t, http.StatusInternalServerError, crash)
	_, err = New(own.cfg(), nil).Complete(ctx, "s", "u", nil)
	if hold, _ := New(own.cfg(), nil).Hold(ctx, err, 5); !hold || own.calls != 2 {
		t.Errorf("own 5xx, canary failing too: hold %v, calls %d; want held after one canary", hold, own.calls)
	}
}
