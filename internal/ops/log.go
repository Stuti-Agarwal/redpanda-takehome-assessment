// NewLogger: slog JSON logger with service name and level.
// Shared by both binaries so log fields are consistent.
// Advisory bodies and secrets are never logged; callers pass IDs and hashes only.

package ops

import (
	"io"
	"log/slog"
)

// NewLogger returns a JSON logger tagged with the service name. An unknown
// level falls back to info rather than failing startup.
func NewLogger(w io.Writer, level, service string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("service", service)
}
