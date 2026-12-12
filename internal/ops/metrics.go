// Metrics struct and NewMetrics: Prometheus counters and histograms on an injected registry.
// Covers records by outcome, LLM latency and errors, repair attempts, confidence histogram, DLQ count, fetch failures, breaker state.
// Passed into adapters and glue; pure logic packages take none.

package ops
