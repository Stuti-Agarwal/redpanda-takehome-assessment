// Package db carries the versioned SQL migrations inside the binary.
// cmd/migrate applies them with goose; the store tests apply the same files, so the two cannot drift.
// Add a change as the next numbered file in migrations/; never edit one that has been applied.

package db

import "embed"

// Migrations holds migrations/*.sql.
//
//go:embed migrations/*.sql
var Migrations embed.FS
