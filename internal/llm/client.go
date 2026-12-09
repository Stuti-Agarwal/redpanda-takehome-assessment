// Client for any OpenAI-compatible endpoint (Ollama by default): Complete posts to /v1/chat/completions with temperature 0 and a JSON schema.
// Ping for readiness and the breaker; request timeout and max tokens from config.
// classify maps 429, 5xx and timeouts to transient errors and other 4xx to permanent ones.

package llm
