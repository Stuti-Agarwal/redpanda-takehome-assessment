// NewLogger: slog JSON logger with service name and level.
// Shared by both binaries so log fields are consistent.
// Advisory bodies and secrets are never logged; helpers take IDs and hashes only.

package ops
