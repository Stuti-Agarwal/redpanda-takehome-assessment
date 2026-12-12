// Package worker is the glue between the kafka adapter and the triage pipeline.
// It decodes an input record, runs the pipeline and decides which output topics the result goes to.
// It contains no triage rules and no Kafka mechanics.
package worker
