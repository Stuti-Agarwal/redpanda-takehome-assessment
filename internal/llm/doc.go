// Package llm is the adapter for any OpenAI-compatible chat endpoint (Ollama by default, a hosted model by env var).
// It owns the HTTP call, error classification and the circuit breaker.
// It knows nothing about prompts or CVEs; callers pass text in and get text back.
package llm
