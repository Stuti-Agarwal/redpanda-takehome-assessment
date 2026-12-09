// Policy{Attempts, Base, Max} and Do: exponential backoff with jitter that stops when the context ends.
// Permanent(err) marks an error as not worth retrying; IsPermanent reads the mark.
// The one retry implementation, reused by llm, fetch and kafka.

package retry
