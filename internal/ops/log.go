// NewLogger: slog JSON logger with service name and level.
// Shared by both binaries so log fields are consistent.
// Advisory bodies and secrets are never logged; callers pass IDs and hashes only.

package ops

import (
	"io"
	"log/slog"
)

// NewLogger returns a JSON logger tagged with the service name.
func NewLogger(w io.Writer, level slog.Level, service string) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})).With("service", service)
}
