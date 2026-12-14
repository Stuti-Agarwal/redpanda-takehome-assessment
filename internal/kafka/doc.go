// Package kafka is the adapter for Redpanda: client construction, the consume-process-produce-commit loop, dead-letter records, and the lag check that lets one lane yield the model to another.
// It guarantees at-least-once delivery by committing an offset only after the outputs for it are acknowledged.
// It handles opaque records and knows nothing about CVEs.
package kafka
