// Typed settings for both binaries: Worker, API, Kafka, LLM, Fetch, Retry.
// LoadWorker and LoadAPI read from an injected getenv with defaults; every problem is reported together at startup.
// Redacted() returns a copy safe to log; nothing else in the repo reads the environment.

package config

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"
)

// Kafka holds the broker connection and the topics one worker uses.
type Kafka struct {
	Brokers      []string
	Group        string
	InputTopic   string
	ResultsTopic string
	AlertsTopic  string
	DLQTopic     string
	FixTopic     string
	TLS          bool
	SASLUser     string
	SASLPassword string
	// YieldToGroup, when set, is another lane's consumer group: this
	// worker's model calls wait while that group has records left.
	YieldToGroup string
}

// LLM points at one OpenAI-compatible endpoint.
type LLM struct {
	BaseURL   string
	Model     string
	APIKey    string
	Timeout   time.Duration
	MaxTokens int
	// ReasoningEffort is sent as-is when set. "none" turns off the thinking
	// phase of models that have one, which structured extraction does not need.
	ReasoningEffort string
	// MaxConcurrency caps the calls in flight to this endpoint from one
	// process, whatever the number of partitions. Zero means no cap.
	MaxConcurrency int
	// MaxTokensField is the request field that carries MaxTokens:
	// "max_tokens" (Ollama and most compatible servers) or
	// "max_completion_tokens" (what OpenAI's newer models require).
	MaxTokensField string
	// OmitTemperature leaves temperature out of the request, for hosted
	// models that reject any value but their default.
	OmitTemperature bool
}

// Fetch limits what the advisory fetcher will download.
type Fetch struct {
	Timeout   time.Duration
	MaxBytes  int64
	MaxRefs   int
	MaxChars  int
	UserAgent string
	CacheTTL  time.Duration
}

// Retry is the policy for transient infrastructure failures.
type Retry struct {
	Attempts int
	Base     time.Duration
	Max      time.Duration
}

// Worker is everything the triage worker needs.
type Worker struct {
	Kafka  Kafka
	LLM    LLM
	Verify LLM // zero Model means "verify with the main model"
	// FallbackURL and FallbackModel replace LLM's endpoint and model when, at
	// start, LLM's endpoint does not list LLM.Model, or later, when its
	// breaker opens; the worker stays on them until it restarts
	// (cmd/worker/endpoint.go). Empty FallbackURL: LLM is used as is.
	FallbackURL   string
	FallbackModel string
	// MinContext, when above 0, is the fewest context tokens the chosen Ollama
	// endpoint must run its model with, or the worker refuses to start
	// (cmd/worker/endpoint.go, checkContext).
	MinContext    int
	Fetch         Fetch
	Retry         Retry
	VerifyRetry   Retry  // tries of a failed second extraction before review
	Mode          string // "multi" (route, extract, decide) or "single" (one call)
	DSN           string
	InventoryPath string
	ReachPath     string // optional code-scan report written by `scan reach`
	VulnsPath     string // optional OSV report written by `scan vulns`
	// ReleaseNotesFetch lets the worker read a package's release page on
	// github.com to judge whether a fix is breaking. On by default; turning
	// it off stops telling GitHub which package versions we look at.
	ReleaseNotesFetch bool
	OpsAddr           string
	LogLevel          slog.Level
	Pprof             bool // serve Go's profiler on the ops port
	MaxRepairs        int
	BreakerFailures   int
	BreakerCooldown   time.Duration
	// FixDir is a checked-out repository to propose version bumps against,
	// read-only. Empty turns the dry-run fix off.
	FixDir string
	// FixRepo ("owner/name", or "scanned=owner/name,..." for one repository
	// per scanned one) and GitHubToken together switch on real pull
	// requests. Either one alone does nothing.
	FixRepo     string
	GitHubToken string
}

// API is everything the serve layer needs.
type API struct {
	Addr     string
	OpsAddr  string
	DSN      string
	LogLevel slog.Level
	Pprof    bool // serve Go's profiler on the ops port
}

// LoadWorker reads the worker's settings. getenv is injected so tests and
// main share one code path.
func LoadWorker(getenv func(string) string) (Worker, error) {
	e := env{get: getenv}
	w := Worker{
		Kafka: Kafka{
			Brokers:      e.list("KAFKA_BROKERS", "redpanda:9092"),
			Group:        e.str("GROUP_ID", "triage-priority"),
			YieldToGroup: e.str("YIELD_TO_GROUP_ID", ""),
			InputTopic:   e.str("LANE_TOPIC", "cve.priority"),
			ResultsTopic: e.str("RESULTS_TOPIC", "triage.results"),
			AlertsTopic:  e.str("ALERTS_TOPIC", "triage.alerts"),
			DLQTopic:     e.str("DLQ_TOPIC", "triage.dlq"),
			FixTopic:     e.str("FIX_TOPIC", "fix.proposals"),
			TLS:          e.boolean("KAFKA_TLS", false),
			SASLUser:     e.str("KAFKA_SASL_USER", ""),
			SASLPassword: e.str("KAFKA_SASL_PASSWORD", ""),
		},
		// LLM_TIMEOUT, LLM_MAX_CONCURRENCY and FETCH_MAX_CHARS equal docker-compose.yml's values; the derivations are there.
		LLM: LLM{
			BaseURL: e.str("LLM_BASE_URL", "http://ollama:11434/v1"),
			// The defaults are the chosen model and setting, so a bare `docker compose up`
			// needs neither. The tag is the exact GGUF build: a bare gemma4:e4b is a
			// different file (MLX) on a Mac than in the Linux container. -text is the build the
			// bundled Ollama loads under its memory limit (docker-compose.yml).
			Model:           e.str("LLM_MODEL", "gemma4:e4b-it-q4_K_M-text"),
			APIKey:          e.str("LLM_API_KEY", ""),
			Timeout:         e.duration("LLM_TIMEOUT", 330*time.Second),
			MaxTokens:       e.integer("LLM_MAX_TOKENS", 1024),
			ReasoningEffort: e.str("LLM_REASONING_EFFORT", "none"),
			MaxConcurrency:  e.integer("LLM_MAX_CONCURRENCY", 1),
			MaxTokensField:  e.str("LLM_MAX_TOKENS_FIELD", "max_tokens"),
			OmitTemperature: e.boolean("LLM_OMIT_TEMPERATURE", false),
		},
		// Off unless set: the host opt-in sets both to the bundled Ollama (README).
		FallbackURL:   e.str("LLM_FALLBACK_URL", ""),
		FallbackModel: e.str("LLM_FALLBACK_MODEL", ""),
		// Off unless set: compose sets it to the bundled Ollama's OLLAMA_CONTEXT_LENGTH.
		MinContext: e.integer("LLM_MIN_CONTEXT", 0),
		Fetch: Fetch{
			Timeout:   e.duration("FETCH_TIMEOUT", 10*time.Second),
			MaxBytes:  int64(e.integer("FETCH_MAX_BYTES", 2<<20)),
			MaxRefs:   e.integer("FETCH_MAX_REFS", 2),
			MaxChars:  e.integer("FETCH_MAX_CHARS", 7300),
			UserAgent: e.str("FETCH_USER_AGENT", "cve-triage/0.1"),
			CacheTTL:  e.duration("FETCH_CACHE_TTL", time.Hour),
		},
		Retry: Retry{
			Attempts: e.integer("RETRY_ATTEMPTS", 3),
			Base:     e.duration("RETRY_BASE", time.Second),
			Max:      e.duration("RETRY_MAX", 30*time.Second),
		},
		Mode:              e.str("TRIAGE_MODE", "multi"),
		DSN:               e.required("DATABASE_URL"),
		InventoryPath:     e.str("INVENTORY_PATH", "seed/inventory.json"),
		ReachPath:         e.str("REACH_PATH", ""),
		VulnsPath:         e.str("VULNS_PATH", ""),
		ReleaseNotesFetch: e.boolean("RELEASE_NOTES_FETCH", true),
		OpsAddr:           e.str("OPS_ADDR", ":9100"),
		LogLevel:          e.level("LOG_LEVEL", slog.LevelInfo),
		Pprof:             e.boolean("PPROF_ENABLED", false),
		MaxRepairs:        e.integer("MAX_REPAIRS", 2),
		BreakerFailures:   e.integer("BREAKER_FAILURES", 3),
		BreakerCooldown:   e.duration("BREAKER_COOLDOWN", 15*time.Second),
		FixDir:            e.str("FIX_MANIFEST_DIR", ""),
		FixRepo:           e.str("FIX_REPO", ""),
		GitHubToken:       e.str("GITHUB_TOKEN", ""),
	}
	// The verify retry defaults come from settings the worker already has:
	// as many tries as any record gets per round (RETRY_ATTEMPTS), and a
	// first delay of up to one breaker cooldown (BREAKER_COOLDOWN), the time
	// the worker already gives a failed model before asking it again. Each
	// delay doubles up to RETRY_MAX, with full jitter as every retry here.
	// They apply only to calls that reached the model: a call the breaker
	// refuses holds the record (triage.Run), and the breaker's gate decides
	// when the model is asked again.
	w.VerifyRetry = Retry{
		Attempts: e.integer("VERIFY_RETRY_MAX", w.Retry.Attempts),
		Base:     e.duration("VERIFY_RETRY_BACKOFF", w.BreakerCooldown),
		Max:      w.Retry.Max,
	}
	// "omit" sends no reasoning_effort at all: an unset variable means the
	// default, so leaving it out needs a word of its own.
	if w.LLM.ReasoningEffort == "omit" {
		w.LLM.ReasoningEffort = ""
	}
	// The verifier shares every LLM_* setting, so each is read and reported once;
	// only its endpoint, model and key come from VERIFY_*.
	w.Verify = w.LLM
	w.Verify.BaseURL, w.Verify.Model, w.Verify.APIKey = e.str("VERIFY_BASE_URL", ""), e.str("VERIFY_MODEL", ""), e.str("VERIFY_API_KEY", "")
	e.errs = append(e.errs, w.validate()...)
	return w, errors.Join(e.errs...)
}

// LoadAPI reads the serve layer's settings.
func LoadAPI(getenv func(string) string) (API, error) {
	e := env{get: getenv}
	a := API{
		Addr:     e.str("API_ADDR", ":8080"),
		OpsAddr:  e.str("OPS_ADDR", ":9100"),
		DSN:      e.required("DATABASE_URL"),
		LogLevel: e.level("LOG_LEVEL", slog.LevelInfo),
		Pprof:    e.boolean("PPROF_ENABLED", false),
	}
	return a, errors.Join(e.errs...)
}

// validate checks relationships between settings that a single env var
// cannot express.
func (w Worker) validate() []error {
	var errs []error
	if len(w.Kafka.Brokers) == 0 {
		errs = append(errs, errors.New("KAFKA_BROKERS: at least one broker is required"))
	}
	if (w.Kafka.SASLUser == "") != (w.Kafka.SASLPassword == "") {
		errs = append(errs, errors.New("KAFKA_SASL_USER and KAFKA_SASL_PASSWORD must be set together"))
	}
	// Its own in-flight record is lag, so a worker yielding to itself would wait forever.
	if w.Kafka.YieldToGroup != "" && w.Kafka.YieldToGroup == w.Kafka.Group {
		errs = append(errs, errors.New("YIELD_TO_GROUP_ID: must not be this worker's own GROUP_ID"))
	}
	if w.Verify.Model == "" && (w.Verify.BaseURL != "" || w.Verify.APIKey != "") {
		errs = append(errs, errors.New("VERIFY_BASE_URL and VERIFY_API_KEY need VERIFY_MODEL: without it the second extraction runs on the main model and ignores them"))
	}
	for name, n := range map[string]int{
		"RETRY_ATTEMPTS": w.Retry.Attempts, "BREAKER_FAILURES": w.BreakerFailures, "VERIFY_RETRY_MAX": w.VerifyRetry.Attempts,
		"FETCH_MAX_REFS": w.Fetch.MaxRefs, "FETCH_MAX_CHARS": w.Fetch.MaxChars, "LLM_MAX_TOKENS": w.LLM.MaxTokens,
		"LLM_MAX_CONCURRENCY": w.LLM.MaxConcurrency, "FETCH_MAX_BYTES": int(w.Fetch.MaxBytes),
	} {
		if n < 1 {
			errs = append(errs, fmt.Errorf("%s: must be at least 1, got %d", name, n))
		}
	}
	// Zero means no timeout to net/http, and a negative retry delay panics in the jitter.
	const verifyBackoff = "VERIFY_RETRY_BACKOFF (default BREAKER_COOLDOWN)"
	for name, d := range map[string]time.Duration{
		"LLM_TIMEOUT": w.LLM.Timeout, "FETCH_TIMEOUT": w.Fetch.Timeout, "FETCH_CACHE_TTL": w.Fetch.CacheTTL,
		"RETRY_BASE": w.Retry.Base, "RETRY_MAX": w.Retry.Max, "BREAKER_COOLDOWN": w.BreakerCooldown, verifyBackoff: w.VerifyRetry.Base,
	} {
		if d <= 0 {
			errs = append(errs, fmt.Errorf("%s: must be more than 0, got %s", name, d))
		}
	}
	// retry.Do caps only the doubled delays, so the first wait is the base itself.
	for name, r := range map[string]Retry{"RETRY_BASE": w.Retry, verifyBackoff: w.VerifyRetry} {
		if r.Base > r.Max {
			errs = append(errs, fmt.Errorf("%s: must not exceed RETRY_MAX (%s), got %s", name, r.Max, r.Base))
		}
	}
	// "owner/name", or "scanned=owner/name,..." with one entry per scanned
	// repository. OpenPR checks the characters before any request.
	if perRepo := strings.Contains(w.FixRepo, "="); w.FixRepo != "" {
		entries := []string{w.FixRepo}
		if perRepo {
			entries = strings.Split(w.FixRepo, ",")
		}
		seen := map[string]bool{}
		for _, kv := range entries {
			repo := strings.TrimSpace(kv)
			if perRepo {
				var scanned string
				if scanned, repo, _ = strings.Cut(repo, "="); strings.TrimSpace(scanned) == "" {
					repo = ""
				}
				repo = strings.TrimSpace(repo)
				// Each scanned repository once, each GitHub one once: a pull request
				// edits the manifest at its path in the scanned checkout.
				if scanned, repo = strings.TrimSpace(scanned), strings.ToLower(repo); seen["s:"+scanned] || seen["r:"+repo] {
					errs = append(errs, fmt.Errorf("FIX_REPO: %q is listed twice", kv))
				}
				seen["s:"+scanned], seen["r:"+repo] = true, true
			}
			if owner, name, _ := strings.Cut(repo, "/"); owner == "" || name == "" || strings.Contains(name, "/") {
				errs = append(errs, fmt.Errorf("FIX_REPO: %q is not owner/name or scanned=owner/name", kv))
			}
		}
	}
	if w.FixRepo != "" && w.GitHubToken != "" && w.FixDir == "" {
		errs = append(errs, errors.New("FIX_REPO and GITHUB_TOKEN: a pull request needs FIX_MANIFEST_DIR, the checkout the fix is proposed from"))
	}
	if (w.FallbackURL == "") != (w.FallbackModel == "") {
		errs = append(errs, errors.New("LLM_FALLBACK_URL and LLM_FALLBACK_MODEL must be set together"))
	}
	if w.Mode != "multi" && w.Mode != "single" {
		errs = append(errs, fmt.Errorf("TRIAGE_MODE: must be multi or single, got %q", w.Mode))
	}
	if f := w.LLM.MaxTokensField; f != "max_tokens" && f != "max_completion_tokens" {
		errs = append(errs, fmt.Errorf("LLM_MAX_TOKENS_FIELD: must be max_tokens or max_completion_tokens, got %q", f))
	}
	if w.MaxRepairs < 0 {
		errs = append(errs, fmt.Errorf("MAX_REPAIRS: must not be negative, got %d", w.MaxRepairs))
	}
	// The pages, the answer and the rest of the prompt must fit the context the
	// server runs, or every long prompt is refused with a 400 and dead-lettered.
	// The figures are docker-compose.yml's FETCH_MAX_CHARS derivation: 2.79
	// chars a token (densest page measured), 886 tokens of other prompt text
	// and 1041 for one repair round.
	if w.MinContext > 0 {
		need := int(math.Ceil(float64(w.Fetch.MaxRefs)*float64(w.Fetch.MaxChars)/2.79)) + w.LLM.MaxTokens + 886 + 1041
		if need > w.MinContext {
			errs = append(errs, fmt.Errorf("FETCH_MAX_REFS x FETCH_MAX_CHARS: %d pages of %d chars, LLM_MAX_TOKENS and the prompt need %d tokens, more than LLM_MIN_CONTEXT (%d)",
				w.Fetch.MaxRefs, w.Fetch.MaxChars, need, w.MinContext))
		}
	}
	return errs
}

// Redacted returns a copy with every secret replaced, safe to log.
func (w Worker) Redacted() Worker {
	w.Kafka.SASLPassword = redact(w.Kafka.SASLPassword)
	w.LLM.APIKey = redact(w.LLM.APIKey)
	w.Verify.APIKey = redact(w.Verify.APIKey)
	w.DSN = redact(w.DSN)
	w.GitHubToken = redact(w.GitHubToken)
	return w
}

// Redacted returns a copy with every secret replaced, safe to log.
func (a API) Redacted() API {
	a.DSN = redact(a.DSN)
	return a
}

func redact(s string) string {
	if s == "" {
		return ""
	}
	return "[redacted]"
}

// env reads typed values and collects every problem instead of stopping at
// the first, so one failed start lists everything that needs fixing.
type env struct {
	get  func(string) string
	errs []error
}

func (e *env) str(key, def string) string {
	if v := strings.TrimSpace(e.get(key)); v != "" {
		return v
	}
	return def
}

func (e *env) required(key string) string {
	v := e.str(key, "")
	if v == "" {
		e.errs = append(e.errs, fmt.Errorf("%s: required", key))
	}
	return v
}

func (e *env) list(key, def string) []string {
	var out []string
	for _, p := range strings.Split(e.str(key, def), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (e *env) integer(key string, def int) int {
	return parse(e, key, def, strconv.Atoi)
}

func (e *env) duration(key string, def time.Duration) time.Duration {
	return parse(e, key, def, func(s string) (time.Duration, error) {
		d, err := time.ParseDuration(s)
		if err != nil {
			err = fmt.Errorf("%w (a number with a unit, e.g. 30s or 5m)", err)
		}
		return d, err
	})
}

func (e *env) level(key string, def slog.Level) slog.Level {
	return parse(e, key, def, func(s string) (l slog.Level, err error) {
		err = l.UnmarshalText([]byte(s))
		return
	})
}

func (e *env) boolean(key string, def bool) bool {
	return parse(e, key, def, strconv.ParseBool)
}

func parse[T any](e *env, key string, def T, conv func(string) (T, error)) T {
	raw := e.str(key, "")
	if raw == "" {
		return def
	}
	v, err := conv(raw)
	if err != nil {
		e.errs = append(e.errs, fmt.Errorf("%s: %w", key, err))
		return def
	}
	return v
}
