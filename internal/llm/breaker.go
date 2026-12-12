// Breaker: opens after N consecutive transient failures, half-opens after a cooldown.
// Do wraps a call; Open reports state so the consumer can pause its partitions.
// No dependency on Kafka; the worker connects the two.

package llm
