// Package retry is the single retry-with-backoff helper used by every adapter.
// Errors marked Permanent are never retried; everything else is treated as transient.
// One implementation means one place to reason about how long a failure can block.
package retry
