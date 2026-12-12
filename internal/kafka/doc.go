// Package kafka is the adapter for Redpanda: client construction, the consume-process-produce-commit loop and dead-letter records.
// It guarantees at-least-once delivery by committing an offset only after the outputs for it are acknowledged.
// It handles opaque records and knows nothing about CVEs.
package kafka
