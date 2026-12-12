// Package ops holds the operational plumbing both binaries share: structured logging, the health/readiness/metrics server and the metric definitions.
// It knows nothing about CVEs.
// Keeping it separate means the worker and the API report health and metrics the same way.
package ops
