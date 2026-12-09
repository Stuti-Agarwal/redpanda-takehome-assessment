// Entry point for the read-only JSON API and web page.
// run(): load config, open the store with the api_ro role, build the handler, start http.Server with explicit timeouts.
// Graceful shutdown on SIGTERM; /healthz, /readyz and /metrics come from internal/ops.

package main
