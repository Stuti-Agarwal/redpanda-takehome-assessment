// Fetcher and New: an http.Client built on the guarded dialer with a 10 s timeout and no cookie jar.
// Fetch: validate URL, check the cache, GET with a 2 MB cap and content-type allowlist, convert to text, sanitise, hash.
// Returns cve.Document; network failures are transient, refusals by the guard are permanent.

package fetch
