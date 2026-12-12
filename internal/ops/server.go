// Serve: small HTTP server exposing /healthz, /readyz and /metrics.
// Readiness calls an injected check (broker reachable, model ping, database ping).
// Stops cleanly when the context is cancelled.

package ops
