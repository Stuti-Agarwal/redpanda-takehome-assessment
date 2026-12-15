// Defaults load with an empty environment.
// Invalid values (bad duration, missing broker, unpaired SASL settings) are reported together.
// Redacted() never contains the API key or DSN password.

package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func fromMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestWorkerDefaults(t *testing.T) {
	w, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x"}))
	if err != nil {
		t.Fatal(err)
	}
	if w.LLM.Model != "gemma4:e4b-it-q4_K_M-text" || w.LLM.ReasoningEffort != "none" || w.LLM.MaxConcurrency != 1 {
		t.Errorf("model defaults: %q, %q", w.LLM.Model, w.LLM.ReasoningEffort)
	}
	if w.MaxRepairs != 2 || w.Kafka.InputTopic != "cve.priority" || w.Kafka.DLQTopic != "triage.dlq" ||
		w.Fetch.MaxRefs != 2 || w.Fetch.MaxChars != 7300 || w.LLM.Timeout != 330*time.Second || w.Pprof || !w.ReleaseNotesFetch {
		t.Errorf("defaults: %+v", w)
	}
	if w.Mode != "multi" || w.LLM.MaxTokensField != "max_tokens" || w.LLM.OmitTemperature {
		t.Errorf("mode and request defaults: %q %+v", w.Mode, w.LLM)
	}
	if w.VerifyRetry != (Retry{Attempts: 3, Base: 15 * time.Second, Max: 30 * time.Second}) {
		t.Errorf("verify retry defaults: %+v", w.VerifyRetry)
	}
	// The verifier is off unless a model is named.
	if w.Verify.Model != "" {
		t.Errorf("verify model default = %q, want empty", w.Verify.Model)
	}
}

func TestWorkerReportsEveryError(t *testing.T) {
	_, err := LoadWorker(fromMap(map[string]string{
		"LLM_TIMEOUT":      "soon",
		"MAX_REPAIRS":      "-1",
		"KAFKA_BROKERS":    " , ",
		"KAFKA_SASL_USER":  "svc",
		"RETRY_ATTEMPTS":   "0",
		"VERIFY_RETRY_MAX": "0",
		"VERIFY_BASE_URL":  "http://verify:11434/v1",
		"LLM_FALLBACK_URL": "http://ollama:11434/v1",
		// The default GROUP_ID: a worker yielding to itself would never run.
		"YIELD_TO_GROUP_ID": "triage-priority",
	}))
	if err == nil {
		t.Fatal("no error")
	}
	for _, key := range []string{"DATABASE_URL", "LLM_TIMEOUT", "MAX_REPAIRS", "KAFKA_BROKERS", "KAFKA_SASL_USER", "RETRY_ATTEMPTS", "VERIFY_RETRY_MAX", "VERIFY_BASE_URL", "LLM_FALLBACK_URL", "YIELD_TO_GROUP_ID"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error does not mention %s:\n%v", key, err)
		}
	}
}

// Values that parse but break the worker: a panic in the retry jitter, no
// timeout, no page ever readable, a first wait above the cap, a mistyped level.
func TestWorkerRejectsOutOfRange(t *testing.T) {
	for _, row := range []struct{ key, val, want string }{
		{"RETRY_BASE", "-1s", "RETRY_BASE"},
		{"RETRY_BASE", "1m", "RETRY_MAX"},
		{"RETRY_MAX", "0", "RETRY_MAX"},
		{"LLM_TIMEOUT", "0", "LLM_TIMEOUT"},
		{"FETCH_TIMEOUT", "0", "FETCH_TIMEOUT"},
		{"FETCH_CACHE_TTL", "-1h", "FETCH_CACHE_TTL"},
		{"FETCH_MAX_BYTES", "0", "FETCH_MAX_BYTES"},
		{"BREAKER_COOLDOWN", "0", "BREAKER_COOLDOWN"},
		{"VERIFY_RETRY_BACKOFF", "-1s", "VERIFY_RETRY_BACKOFF"},
		{"VERIFY_RETRY_BACKOFF", "1m", "VERIFY_RETRY_BACKOFF"},
		// VERIFY_RETRY_BACKOFF unset: the verify base is BREAKER_COOLDOWN.
		{"BREAKER_COOLDOWN", "1m", "must not exceed RETRY_MAX"},
		{"LOG_LEVEL", "warning", "LOG_LEVEL"},
	} {
		_, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", row.key: row.val}))
		if err == nil || !strings.Contains(err.Error(), row.want) {
			t.Errorf("%s=%s: error %v does not name %s", row.key, row.val, err, row.want)
		}
	}
	if _, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LOG_LEVEL": "warn"})); err != nil {
		t.Errorf("LOG_LEVEL=warn: %v", err)
	}
	if _, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "BREAKER_COOLDOWN": "30s", "RETRY_MAX": "30s"})); err != nil {
		t.Errorf("BREAKER_COOLDOWN equal to RETRY_MAX: %v", err)
	}
	if _, err := LoadAPI(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LOG_LEVEL": "warning"})); err == nil || !strings.Contains(err.Error(), "LOG_LEVEL") {
		t.Errorf("API LOG_LEVEL=warning: %v", err)
	}
}

func TestAPIConfig(t *testing.T) {
	if _, err := LoadAPI(fromMap(nil)); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Errorf("missing DATABASE_URL: %v", err)
	}
	a, err := LoadAPI(fromMap(map[string]string{"DATABASE_URL": "postgres://u:hunter2@db/x", "PPROF_ENABLED": "true"}))
	if err != nil || a.Addr != ":8080" || !a.Pprof {
		t.Errorf("%+v, %v", a, err)
	}
	if s := fmt.Sprintf("%+v", a.Redacted()); strings.Contains(s, "hunter2") {
		t.Errorf("redacted API config leaks the DSN: %s", s)
	}
}

func TestRedactedHidesSecrets(t *testing.T) {
	w, err := LoadWorker(fromMap(map[string]string{
		"DATABASE_URL":        "postgres://u:dbsecret@db/x",
		"LLM_API_KEY":         "llmsecret",
		"VERIFY_MODEL":        "v",
		"VERIFY_API_KEY":      "verifysecret",
		"KAFKA_SASL_USER":     "svc",
		"KAFKA_SASL_PASSWORD": "kafkasecret",
		"GITHUB_TOKEN":        "ghsecret",
		"FIX_REPO":            "acme/web-app",
		"FIX_MANIFEST_DIR":    "/repo",
	}))
	if err != nil {
		t.Fatal(err)
	}
	s := fmt.Sprintf("%+v", w.Redacted())
	for _, secret := range []string{"dbsecret", "llmsecret", "verifysecret", "kafkasecret", "ghsecret"} {
		if strings.Contains(s, secret) {
			t.Errorf("redacted config contains %q", secret)
		}
	}
	// A pull request needs a checkout to propose from; a token alone is inert.
	_, err = LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "GITHUB_TOKEN": "ghsecret", "FIX_REPO": "acme/web-app"}))
	if err == nil || !strings.Contains(err.Error(), "FIX_MANIFEST_DIR") || strings.Contains(err.Error(), "ghsecret") {
		t.Errorf("token and repository without a checkout: %v", err)
	}
	if _, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "GITHUB_TOKEN": "ghsecret"})); err != nil {
		t.Errorf("a token alone must not stop the worker: %v", err)
	}
	for repo, ok := range map[string]bool{
		"acme/web-app": true, "payments=acme/payments, search=acme/search": true,
		"acme": false, "acme/a,acme/b": false, "payments=acme": false, "=acme/a": false, "payments=acme/a,": false,
		"payments=acme/a,payments=acme/b": false, "payments=acme/a,search=acme/a": false,
	} {
		_, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "FIX_REPO": repo}))
		if (err == nil) != ok {
			t.Errorf("FIX_REPO=%q: %v", repo, err)
		}
	}
	if w.DSN != "postgres://u:dbsecret@db/x" {
		t.Error("Redacted must not change the original")
	}
}

func TestHostedModelSettings(t *testing.T) {
	w, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "TRIAGE_MODE": "single",
		"LLM_REASONING_EFFORT": "omit", "LLM_MAX_TOKENS_FIELD": "max_completion_tokens", "LLM_OMIT_TEMPERATURE": "true"}))
	if err != nil || w.Mode != "single" || w.LLM.ReasoningEffort != "" || w.Verify.ReasoningEffort != "" ||
		w.LLM.MaxTokensField != "max_completion_tokens" || !w.LLM.OmitTemperature {
		t.Errorf("%+v, %v", w.LLM, err)
	}
	_, err = LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "TRIAGE_MODE": "both", "LLM_MAX_TOKENS_FIELD": "tokens"}))
	for _, want := range []string{"TRIAGE_MODE", "LLM_MAX_TOKENS_FIELD"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not name %s", err, want)
		}
	}
}

// The verifier copies the LLM_* settings, so a bad one is reported once, and
// VERIFY_* still sets its own endpoint, model and key.
func TestVerifySharesLLMSettings(t *testing.T) {
	_, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LLM_TIMEOUT": "30"}))
	if err == nil || strings.Count(err.Error(), "LLM_TIMEOUT") != 1 || !strings.Contains(err.Error(), "e.g. 30s") {
		t.Errorf("want one LLM_TIMEOUT error with an example unit, got:\n%v", err)
	}
	w, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LLM_TIMEOUT": "45s",
		"LLM_API_KEY": "main", "VERIFY_BASE_URL": "http://verify/v1", "VERIFY_MODEL": "checker", "VERIFY_API_KEY": "second"}))
	if err != nil || w.Verify.Timeout != 45*time.Second || w.Verify.MaxTokens != w.LLM.MaxTokens ||
		w.Verify.BaseURL != "http://verify/v1" || w.Verify.Model != "checker" || w.Verify.APIKey != "second" {
		t.Errorf("verify: %+v, %v", w.Verify, err)
	}
	// Unset VERIFY_* stays empty: the worker reads an empty model as "verify with the main model".
	if w, _ = LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LLM_API_KEY": "main"})); w.Verify.Model != "" || w.Verify.BaseURL != "" || w.Verify.APIKey != "" {
		t.Errorf("unset verify overrides: %+v", w.Verify)
	}
}

// The verify retry follows RETRY_ATTEMPTS and BREAKER_COOLDOWN unless set.
func TestVerifyRetryFollowsRetryAndBreaker(t *testing.T) {
	w, err := LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x",
		"RETRY_ATTEMPTS": "5", "BREAKER_COOLDOWN": "40s", "RETRY_MAX": "1m"}))
	if err != nil {
		t.Fatal(err)
	}
	if w.VerifyRetry != (Retry{Attempts: 5, Base: 40 * time.Second, Max: time.Minute}) {
		t.Errorf("derived: %+v", w.VerifyRetry)
	}
	w, err = LoadWorker(fromMap(map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "VERIFY_RETRY_MAX": "2", "VERIFY_RETRY_BACKOFF": "1s"}))
	if err != nil || w.VerifyRetry.Attempts != 2 || w.VerifyRetry.Base != time.Second {
		t.Errorf("set: %+v, %v", w.VerifyRetry, err)
	}
}

// Every VERIFY_ setting the worker reads reaches it through docker-compose.yml's
// x-worker-env and is listed in .env.example; one left out is silently ignored.
func TestComposePassesVerifySettings(t *testing.T) {
	var keys []string
	if _, err := LoadWorker(func(k string) string {
		if strings.HasPrefix(k, "VERIFY_") {
			keys = append(keys, k)
		}
		return map[string]string{"DATABASE_URL": "postgres://u:p@db/x"}[k]
	}); err != nil || len(keys) == 0 {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	_, env, _ := strings.Cut(string(compose), "\nx-worker-env:")
	env, _, _ = strings.Cut(env, "\nx-worker:")
	for _, k := range keys {
		if !strings.Contains(env, "\n  "+k+": ${"+k+":-") {
			t.Errorf("%s is not passed through x-worker-env", k)
		}
		if !strings.Contains(string(example), "\n# "+k+"=") {
			t.Errorf("%s is not in .env.example", k)
		}
	}
}

// Pages that do not fit the server's context are refused at start: the
// shipped compose defaults fit, 12,000-character pages (the dead-lettered
// demo run, design notes linked from the README) do not, and LLM_MIN_CONTEXT=0 skips the check.
func TestPagesMustFitTheContext(t *testing.T) {
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	shipped := func(key string) string {
		m := regexp.MustCompile(`\$\{` + key + `:-(\d+)\}`).FindSubmatch(compose)
		if m == nil {
			t.Fatalf("no %s default in docker-compose.yml", key)
		}
		return string(m[1])
	}
	env := map[string]string{"DATABASE_URL": "postgres://u:p@db/x", "LLM_MIN_CONTEXT": shipped("OLLAMA_CONTEXT_LENGTH"), "FETCH_MAX_CHARS": shipped("FETCH_MAX_CHARS")}
	if _, err := LoadWorker(fromMap(env)); err != nil {
		t.Errorf("compose defaults: %v", err)
	}
	env["FETCH_MAX_CHARS"] = "12000"
	if _, err := LoadWorker(fromMap(env)); err == nil || !strings.Contains(err.Error(), "LLM_MIN_CONTEXT") {
		t.Errorf("12000-character pages in an 8k context: %v, want LLM_MIN_CONTEXT named", err)
	}
	env["LLM_MIN_CONTEXT"] = "0"
	if _, err := LoadWorker(fromMap(env)); err != nil {
		t.Errorf("LLM_MIN_CONTEXT=0 must skip the check: %v", err)
	}
}
