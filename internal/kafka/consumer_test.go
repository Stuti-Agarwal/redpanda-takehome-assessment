// Uses a fake client to assert ordering: produce ack happens before commit.
// A handler error after retries yields one DLQ record with the right headers and the offset still commits.
// Pause stops polling; Resume continues from the committed offset.

package kafka
