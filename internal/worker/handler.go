// Glue between Kafka and the pipeline: Handle parses the record, calls Pipeline.Run and encodes the result.
// outputs: always `triage.results`; also `triage.alerts` for a published P1; `fix.proposals` when a non-breaking bump exists.
// Malformed input is a permanent error (DLQ); a skip produces nothing.

package worker
