package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
	"github.com/nginx-guard/nginx-guard/internal/update"
)

type appFakeSourceRunner struct {
	commit string
}

func (runner appFakeSourceRunner) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, error) {
	switch {
	case name == "git" && len(args) >= 2 && args[0] == "clone":
		destination := args[len(args)-1]
		files := map[string]string{
			"configs/config.example.yaml":             "version: 1\n",
			"configs/web-abuse-default.example.yaml":  "id: web-abuse\n",
			"deploy/systemd/nginx-guardd.service":     "[Unit]\n",
			"deploy/systemd/nginx-guard-web.service":  "[Unit]\n",
			"deploy/systemd/nginx-guard.tmpfiles":     "d /var/lib/nginx-guard 0750\n",
			"deploy/debian/install.sh":                "#!/bin/sh\n",
			"deploy/nginx/nginx-guard.example.conf":   "log_format\n",
			"deploy/prometheus/nginx-guard.rules.yml": "groups: []\n",
			"web/package.json":                        "{}\n",
		}
		for file, contents := range files {
			target := filepath.Join(destination, filepath.FromSlash(file))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(target, []byte(contents), 0o644); err != nil {
				return nil, err
			}
		}
		return nil, nil
	case name == "git" && len(args) >= 3 && args[0] == "-C" && args[2] == "rev-parse":
		return []byte(runner.commit + "\n"), nil
	case name == "go" && len(args) >= 2 && args[0] == "build":
		output := ""
		for index := 0; index < len(args)-1; index++ {
			if args[index] == "-o" {
				output = args[index+1]
			}
		}
		if output == "" {
			return nil, errors.New("missing -o output")
		}
		if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(output, []byte("binary"), 0o755)
	case name == "pnpm" && len(args) >= 3 && args[0] == "--dir" && args[1] == "web":
		if args[2] == "build" {
			dist := filepath.Join(dir, "web", "dist")
			if err := os.MkdirAll(dist, 0o755); err != nil {
				return nil, err
			}
			return nil, os.WriteFile(filepath.Join(dist, "index.html"), []byte("<html></html>"), 0o644)
		}
		return nil, nil
	default:
		return nil, errors.New("unexpected command: " + name + " " + strings.Join(args, " "))
	}
}

func newSourceBuildTestDaemon(t *testing.T, stagingDir string) *Daemon {
	t.Helper()
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
		Update: config.UpdateConfig{
			Enabled:          true,
			Channel:          "stable",
			StagingDir:       stagingDir,
			MaxBundleBytes:   1 << 20,
			MaxManifestBytes: 1 << 20,
			SourceBuild: config.SourceBuildConfig{
				Enabled:       true,
				RepositoryURL: "https://github.com/blackhiden/Nginx-Guard.git",
				Branch:        "main",
				BuildTimeout:  time.Minute,
			},
		},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	builder, err := update.NewSourceBuilder(update.SourceBuilderOptions{
		StagingDir:    stagingDir,
		RepositoryURL: "https://github.com/blackhiden/Nginx-Guard.git",
		Branch:        "main",
		Limits:        update.BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16},
		Runner:        appFakeSourceRunner{commit: strings.Repeat("d", 40)},
	})
	if err != nil {
		t.Fatalf("NewSourceBuilder() returned an error: %v", err)
	}
	daemon.updateService.sourceBuilder = builder
	return daemon
}

func TestSourceBuildStagesAndAuthorizesApply(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	daemon := newSourceBuildTestDaemon(t, stagingDir)
	result, err := daemon.SourceBuild(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-1", true)
	if err != nil {
		t.Fatalf("SourceBuild() returned an error: %v", err)
	}
	if result.State != store.UpdateStateFetching {
		t.Fatalf("SourceBuild() = %#v, want fetching", result)
	}
	state := waitForUpdateState(t, daemon, store.UpdateStateApplying)
	wantVersion := update.SourceBuildVersionPrefix + strings.Repeat("d", 12)
	if state.StagedVersion != wantVersion {
		t.Fatalf("applying state = %#v, want staged %q", state, wantVersion)
	}
	contents := waitForFile(t, filepath.Join(stagingDir, update.AuthorizationMarkerName))
	marker, err := update.ParseAuthorizationMarker(contents)
	if err != nil {
		t.Fatalf("ParseAuthorizationMarker() returned an error: %v", err)
	}
	if marker.Operation != update.OperationSourceApply || marker.Version != wantVersion {
		t.Fatalf("marker = %#v, want source_apply %q", marker, wantVersion)
	}
	status, err := daemon.UpdateStatus(context.Background())
	if err != nil {
		t.Fatalf("UpdateStatus() returned an error: %v", err)
	}
	if !status.SourceBuildAvailable || status.OnlineAvailable {
		t.Fatalf("status availability = %#v, want source build only", status)
	}
}

func TestSourceBuildRequiresConfirmation(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	daemon := newSourceBuildTestDaemon(t, stagingDir)
	if _, err := daemon.SourceBuild(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", false); !errors.Is(err, ErrUpdateConfirmationRequired) {
		t.Fatalf("SourceBuild() error = %v, want ErrUpdateConfirmationRequired", err)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists without confirmation: %v", err)
	}
}

func TestSourceBuildDisabledWithoutConfiguration(t *testing.T) {
	t.Parallel()

	daemon := newUpdateTestDaemon(t, t.TempDir(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if _, err := daemon.SourceBuild(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); !errors.Is(err, ErrSourceBuildDisabled) {
		t.Fatalf("SourceBuild() error = %v, want ErrSourceBuildDisabled", err)
	}
}
