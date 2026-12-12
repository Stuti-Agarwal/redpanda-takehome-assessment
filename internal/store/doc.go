// Package store is the read-only Postgres adapter.
// It serves the API's queries and the two lookups the pipeline needs (is this CVE on KEV, has this input been triaged already).
// The service never writes to Postgres; Redpanda Connect does.
package store
