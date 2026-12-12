// Typed settings for both binaries: Worker, API, Kafka, LLM, Fetch, Thresholds, Weights.
// LoadWorker and LoadAPI read from an injected getenv with defaults; every problem is reported together at startup.
// Redacted() returns a copy safe to log; nothing else in the repo reads the environment.

package config

import (
	"errors"
	"fmt"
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

// Weights are the shares of each input in the confidence score. They sum to 1.
type Weights struct {
	Quotes    float64
	Model     float64
	Agreement float64
	Source    float64
}

// Thresholds split the confidence score into publish, verify and review.
type Thresholds struct {
	Publish float64 // at or above: publish
	Review  float64 // below: review; in between: verify
}

// Retry is the policy for transient infrastructure failures.
type Retry struct {
	Attempts int
	Base     time.Duration
	Max      time.Duration
}

// Worker is everything the triage worker needs.
type Worker struct {
	Kafka         Kafka
	LLM           LLM
	Verify        LLM // zero Model means "verify with the main model"
	Fetch         Fetch
	Weights       Weights
	Thresholds    Thresholds
	Retry         Retry
	DSN           string
	InventoryPath string
	ReachPath     string // optional code-scan report written by `scan reach`
	VulnsPath     string // optional OSV report written by `scan vulns`
	// ReleaseNotesFetch lets the worker read a package's release page on
	// github.com to judge whether a fix is breaking. Off by default: it
	// tells GitHub which package versions we look at.
	ReleaseNotesFetch bool
	OpsAddr           string
	LogLevel          string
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
	LogLevel string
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
			InputTopic:   e.str("LANE_TOPIC", "cve.priority"),
			ResultsTopic: e.str("RESULTS_TOPIC", "triage.results"),
			AlertsTopic:  e.str("ALERTS_TOPIC", "triage.alerts"),
			DLQTopic:     e.str("DLQ_TOPIC", "triage.dlq"),
			FixTopic:     e.str("FIX_TOPIC", "fix.proposals"),
			TLS:          e.boolean("KAFKA_TLS", false),
			SASLUser:     e.str("KAFKA_SASL_USER", ""),
			SASLPassword: e.str("KAFKA_SASL_PASSWORD", ""),
		},
		LLM: LLM{
			BaseURL: e.str("LLM_BASE_URL", "http://ollama:11434/v1"),
			// The defaults are the model and setting chosen from the benchmark
			// in docs/tradeoffs.md, so a bare `docker compose up` needs neither.
			Model:           e.str("LLM_MODEL", "qwen3.5:4b"),
			APIKey:          e.str("LLM_API_KEY", ""),
			Timeout:         e.duration("LLM_TIMEOUT", 120*time.Second),
			MaxTokens:       e.integer("LLM_MAX_TOKENS", 1024),
			ReasoningEffort: e.str("LLM_REASONING_EFFORT", "none"),
			MaxConcurrency:  e.integer("LLM_MAX_CONCURRENCY", 2),
		},
		Verify: LLM{
			BaseURL:         e.str("VERIFY_BASE_URL", ""),
			Model:           e.str("VERIFY_MODEL", ""),
			APIKey:          e.str("VERIFY_API_KEY", ""),
			Timeout:         e.duration("LLM_TIMEOUT", 120*time.Second),
			MaxTokens:       e.integer("LLM_MAX_TOKENS", 1024),
			ReasoningEffort: e.str("LLM_REASONING_EFFORT", "none"),
			MaxConcurrency:  e.integer("LLM_MAX_CONCURRENCY", 2),
		},
		Fetch: Fetch{
			Timeout:   e.duration("FETCH_TIMEOUT", 10*time.Second),
			MaxBytes:  int64(e.integer("FETCH_MAX_BYTES", 2<<20)),
			MaxRefs:   e.integer("FETCH_MAX_REFS", 2),
			MaxChars:  e.integer("FETCH_MAX_CHARS", 12000),
			UserAgent: e.str("FETCH_USER_AGENT", "cve-triage/0.1"),
			CacheTTL:  e.duration("FETCH_CACHE_TTL", time.Hour),
		},
		Weights: Weights{
			Quotes:    e.float("WEIGHT_QUOTES", 0.4),
			Model:     e.float("WEIGHT_MODEL", 0.2),
			Agreement: e.float("WEIGHT_AGREEMENT", 0.2),
			Source:    e.float("WEIGHT_SOURCE", 0.2),
		},
		Thresholds: Thresholds{
			Publish: e.float("CONFIDENCE_PUBLISH", 0.8),
			Review:  e.float("CONFIDENCE_REVIEW", 0.5),
		},
		Retry: Retry{
			Attempts: e.integer("RETRY_ATTEMPTS", 3),
			Base:     e.duration("RETRY_BASE", time.Second),
			Max:      e.duration("RETRY_MAX", 30*time.Second),
		},
		DSN:               e.required("DATABASE_URL"),
		InventoryPath:     e.str("INVENTORY_PATH", "seed/inventory.json"),
		ReachPath:         e.str("REACH_PATH", ""),
		VulnsPath:         e.str("VULNS_PATH", ""),
		ReleaseNotesFetch: e.boolean("RELEASE_NOTES_FETCH", false),
		OpsAddr:           e.str("OPS_ADDR", ":9100"),
		LogLevel:          e.str("LOG_LEVEL", "info"),
		Pprof:             e.boolean("PPROF_ENABLED", false),
		MaxRepairs:        e.integer("MAX_REPAIRS", 2),
		BreakerFailures:   e.integer("BREAKER_FAILURES", 3),
		BreakerCooldown:   e.duration("BREAKER_COOLDOWN", 15*time.Second),
		FixDir:            e.str("FIX_MANIFEST_DIR", ""),
		FixRepo:           e.str("FIX_REPO", ""),
		GitHubToken:       e.str("GITHUB_TOKEN", ""),
	}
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
		LogLevel: e.str("LOG_LEVEL", "info"),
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
	if sum := w.Weights.Quotes + w.Weights.Model + w.Weights.Agreement + w.Weights.Source; math.Abs(sum-1) > 1e-9 {
		errs = append(errs, fmt.Errorf("WEIGHT_*: weights must sum to 1, got %.3f", sum))
	}
	if t := w.Thresholds; !(0 <= t.Review && t.Review <= t.Publish && t.Publish <= 1) {
		errs = append(errs, fmt.Errorf("CONFIDENCE_*: need 0 <= review (%.2f) <= publish (%.2f) <= 1", t.Review, t.Publish))
	}
	for name, n := range map[string]int{
		"RETRY_ATTEMPTS": w.Retry.Attempts, "BREAKER_FAILURES": w.BreakerFailures,
		"FETCH_MAX_REFS": w.Fetch.MaxRefs, "FETCH_MAX_CHARS": w.Fetch.MaxChars, "LLM_MAX_TOKENS": w.LLM.MaxTokens,
		"LLM_MAX_CONCURRENCY": w.LLM.MaxConcurrency,
	} {
		if n < 1 {
			errs = append(errs, fmt.Errorf("%s: must be at least 1, got %d", name, n))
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
	if w.MaxRepairs < 0 {
		errs = append(errs, fmt.Errorf("MAX_REPAIRS: must not be negative, got %d", w.MaxRepairs))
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

func (e *env) float(key string, def float64) float64 {
	return parse(e, key, def, func(s string) (float64, error) { return strconv.ParseFloat(s, 64) })
}

func (e *env) duration(key string, def time.Duration) time.Duration {
	return parse(e, key, def, time.ParseDuration)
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
