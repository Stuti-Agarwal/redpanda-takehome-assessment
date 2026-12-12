// Consumer and Handler type: poll, process each partition in order (partitions in parallel), produce outputs, wait for acks, then commit.
// Pause and Resume for the breaker; onRevoked commits finished work.
// Transient handler errors are retried, then sent to the DLQ; knows nothing about CVEs.

package kafka
