package app

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
)

func TestNewWithLoggerEmitsDebugDiagnostics(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := NewWithLogger(context.Background(), configuration, logger)
	if err != nil {
		t.Fatalf("NewWithLogger() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	if _, err := daemon.Diagnostics(context.Background()); err != nil {
		t.Fatalf("Diagnostics() returned an error: %v", err)
	}

	output := buffer.String()
	for _, want := range []string{"firewall_plan_built", "daemon_initialized", "firewall_diagnostics"} {
		if !strings.Contains(output, want) {
			t.Fatalf("debug log output missing %q:\n%s", want, output)
		}
	}
}

func TestNewWithLoggerSuppressesDebugAtInfoLevel(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelInfo}))
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
	}
	daemon, err := NewWithLogger(context.Background(), configuration, logger)
	if err != nil {
		t.Fatalf("NewWithLogger() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	if _, err := daemon.Diagnostics(context.Background()); err != nil {
		t.Fatalf("Diagnostics() returned an error: %v", err)
	}

	if output := buffer.String(); strings.Contains(output, "firewall_plan_built") {
		t.Fatalf("info-level logger emitted debug output:\n%s", output)
	}
}
