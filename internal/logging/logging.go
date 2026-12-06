// Package logging configures structured application logging.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// New returns a JSON logger for a supported log level.
func New(level string, writer io.Writer) (*slog.Logger, error) {
	var configuredLevel slog.Level
	switch strings.ToLower(level) {
	case "debug":
		configuredLevel = slog.LevelDebug
	case "info":
		configuredLevel = slog.LevelInfo
	case "warn", "warning":
		configuredLevel = slog.LevelWarn
	case "error":
		configuredLevel = slog.LevelError
	default:
		return nil, fmt.Errorf("unsupported log level %q", level)
	}

	return slog.New(slog.NewJSONHandler(writer, &slog.HandlerOptions{Level: configuredLevel})), nil
}
