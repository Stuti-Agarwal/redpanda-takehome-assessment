// Store, New, Close and Ping over a pgx pool.
// Opened with a read-only role; the service never writes to Postgres (Connect does).
// Pool size and timeouts from config.

package store
