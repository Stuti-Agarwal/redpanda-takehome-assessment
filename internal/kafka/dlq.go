// dlqRecord: wraps the original record for the dead-letter topic.
// Headers carry the error, attempt count, and original topic, partition and offset.
// Key and value are unchanged so replay is a plain re-produce.

package kafka
