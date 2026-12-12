// Typed settings for both binaries: Worker, API, Kafka, LLM, Fetch, Thresholds, Weights.
// LoadWorker and LoadAPI read from an injected getenv with defaults; Validate fails fast at startup with every problem listed.
// Redacted() returns a copy safe to log; nothing else in the repo reads the environment.

package config
