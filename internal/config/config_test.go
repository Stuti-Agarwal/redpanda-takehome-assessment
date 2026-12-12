// Defaults load with an empty environment.
// Invalid values (bad duration, thresholds out of order, missing broker) are reported together.
// Redacted() never contains the API key or DSN password.

package config

import (
	"fmt"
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
	if w.LLM.Model != "qwen3.5:4b" || w.LLM.ReasoningEffort != "none" || w.LLM.MaxConcurrency != 2 {
		t.Errorf("model defaults: %q, %q", w.LLM.Model, w.LLM.ReasoningEffort)
	}
	if w.Thresholds != (Thresholds{Publish: 0.8, Review: 0.5}) || w.Weights != (Weights{0.4, 0.2, 0.2, 0.2}) {
		t.Errorf("scoring defaults: %+v %+v", w.Thresholds, w.Weights)
	}
	if w.MaxRepairs != 2 || w.Kafka.InputTopic != "cve.priority" || w.Kafka.DLQTopic != "triage.dlq" ||
		w.Fetch.MaxRefs != 2 || w.LLM.Timeout != 120*time.Second || w.Pprof {
		t.Errorf("defaults: %+v", w)
	}
	// The verifier is off unless a model is named.
	if w.Verify.Model != "" {
		t.Errorf("verify model default = %q, want empty", w.Verify.Model)
	}
}

func TestWorkerReportsEveryError(t *testing.T) {
	_, err := LoadWorker(fromMap(map[string]string{
		"LLM_TIMEOUT":        "soon",
		"MAX_REPAIRS":        "-1",
		"CONFIDENCE_PUBLISH": "0.4",
		"CONFIDENCE_REVIEW":  "0.6",
		"WEIGHT_QUOTES":      "0.9",
		"KAFKA_BROKERS":      " , ",
		"KAFKA_SASL_USER":    "svc",
		"RETRY_ATTEMPTS":     "0",
	}))
	if err == nil {
		t.Fatal("no error")
	}
	for _, key := range []string{"DATABASE_URL", "LLM_TIMEOUT", "MAX_REPAIRS", "CONFIDENCE_", "WEIGHT_", "KAFKA_BROKERS", "KAFKA_SASL_USER", "RETRY_ATTEMPTS"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error does not mention %s:\n%v", key, err)
		}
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
