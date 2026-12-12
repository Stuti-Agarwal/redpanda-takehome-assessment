// Small in-memory TTL cache keyed by URL, safe for concurrent use.
// Avoids refetching an advisory when a CVE is re-triaged minutes later.
// shortcut: per-instance; move to a shared cache when running many workers.

package fetch
