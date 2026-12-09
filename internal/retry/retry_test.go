// Do stops at Attempts and returns the last error.
// A Permanent error returns immediately without sleeping.
// Context cancellation interrupts the backoff.

package retry
