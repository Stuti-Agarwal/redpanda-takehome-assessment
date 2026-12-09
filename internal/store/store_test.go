// Integration tests against real Postgres (skipped without TEST_DSN).
// Sink upsert SQL: an older version does not overwrite, an equal version does, and the history trigger fires on a priority change.
// List filters and limit cap.

package store
