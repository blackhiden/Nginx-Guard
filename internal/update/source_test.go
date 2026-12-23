package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSourceRunner simulates the fixed git, go, and pnpm commands without
// invoking real tools. It creates the minimal source tree the builder packages.
type fakeSourceRunner struct {
	commit string
	failOn string
}

func (runner fakeSourceRunner) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, error) {
	command := name + " " + strings.Join(args, " ")
	if runner.failOn != "" && strings.Contains(command, runner.failOn) {
		return nil, errors.New("simulated command failure")
	}
	switch {
	case name == "git" && len(args) >= 2 && args[0] == "clone":
		destination := args[len(args)-1]
		if err := createFakeSourceTree(destination); err != nil {
			return nil, err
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
		return nil, os.WriteFile(output, []byte("binary "+filepath.Base(output)), 0o755)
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
		return nil, errors.New("unexpected command: " + command)
	}
}

func createFakeSourceTree(destination string) error {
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
	for name, contents := range files {
		target := filepath.Join(destination, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(contents), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func newTestSourceBuilder(t *testing.T, stagingDir string, runner CommandRunner) *SourceBuilder {
	t.Helper()
	builder, err := NewSourceBuilder(SourceBuilderOptions{
		StagingDir:    stagingDir,
		RepositoryURL: "https://github.com/blackhiden/Nginx-Guard.git",
		Branch:        "main",
		Limits:        BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16},
		Runner:        runner,
	})
	if err != nil {
		t.Fatalf("NewSourceBuilder() returned an error: %v", err)
	}
	return builder
}

func TestSourceBuilderBuildsAndStagesBundle(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	commit := strings.Repeat("a", 40)
	builder := newTestSourceBuilder(t, stagingDir, fakeSourceRunner{commit: commit})
	var stages []string
	staged, err := builder.Build(context.Background(), func(progress SourceBuildProgress) {
		stages = append(stages, progress.Stage)
	})
	if err != nil {
		t.Fatalf("Build() returned an error: %v", err)
	}
	if staged.Version != SourceBuildVersionPrefix+commit[:12] {
		t.Fatalf("staged version = %q, want %q", staged.Version, SourceBuildVersionPrefix+commit[:12])
	}
	if _, err := os.Stat(filepath.Join(staged.Path, SourceBuildManifestName)); err != nil {
		t.Fatalf("source-build manifest missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(staged.Path, StagedMarkerName)); err != nil {
		t.Fatalf("staged marker missing: %v", err)
	}
	verified, err := VerifySourceStagedBundle(staged.Path, BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16})
	if err != nil {
		t.Fatalf("VerifySourceStagedBundle() returned an error: %v", err)
	}
	if verified.Version != staged.Version || verified.ManifestHash != staged.ManifestHash {
		t.Fatalf("verified bundle = %#v, want version %q hash %q", verified, staged.Version, staged.ManifestHash)
	}
	if len(stages) == 0 || stages[len(stages)-1] != "staged" {
		t.Fatalf("progress stages = %v, want a final staged stage", stages)
	}
}

func TestSourceBuilderRejectsUnsafeOptions(t *testing.T) {
	t.Parallel()

	base := SourceBuilderOptions{
		StagingDir:    t.TempDir(),
		RepositoryURL: "https://github.com/blackhiden/Nginx-Guard.git",
		Branch:        "main",
		Limits:        BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16},
	}
	cases := map[string]func(*SourceBuilderOptions){
		"relative staging": func(options *SourceBuilderOptions) { options.StagingDir = "updates" },
		"insecure repo":    func(options *SourceBuilderOptions) { options.RepositoryURL = "http://example.test/repo.git" },
		"unsafe branch":    func(options *SourceBuilderOptions) { options.Branch = "-main" },
		"zero limits":      func(options *SourceBuilderOptions) { options.Limits = BundleLimits{} },
		"short timeout":    func(options *SourceBuilderOptions) { options.Timeout = time.Second },
	}
	for name, mutate := range cases {
		options := base
		mutate(&options)
		if _, err := NewSourceBuilder(options); err == nil {
			t.Errorf("%s: NewSourceBuilder() accepted invalid options", name)
		}
	}
}

func TestVerifySourceStagedBundleRejectsTamperedArtifact(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	builder := newTestSourceBuilder(t, stagingDir, fakeSourceRunner{commit: strings.Repeat("b", 40)})
	staged, err := builder.Build(context.Background(), nil)
	if err != nil {
		t.Fatalf("Build() returned an error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staged.Path, "bin", "nginx-guard"), []byte("tampered"), 0o755); err != nil {
		t.Fatalf("tamper artifact: %v", err)
	}
	if _, err := VerifySourceStagedBundle(staged.Path, BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16}); err == nil {
		t.Fatal("VerifySourceStagedBundle() accepted a tampered artifact")
	}
}

func TestExecutorVerifiesSourceApplyMarker(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	builder := newTestSourceBuilder(t, stagingDir, fakeSourceRunner{commit: strings.Repeat("c", 40)})
	staged, err := builder.Build(context.Background(), nil)
	if err != nil {
		t.Fatalf("Build() returned an error: %v", err)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	markerPath := filepath.Join(stagingDir, AuthorizationMarkerName)
	marker := AuthorizationMarker{
		SchemaVersion: AuthorizationMarkerSchemaVersion,
		Operation:     OperationSourceApply,
		Version:       staged.Version,
		ManifestHash:  staged.ManifestHash,
		Nonce:         "nonce",
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Actor:         "user:admin",
	}
	contents, err := json.Marshal(marker)
	if err != nil {
		t.Fatalf("encode marker: %v", err)
	}
	if err := os.WriteFile(markerPath, contents, 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	executor, err := NewExecutor(ExecutorOptions{
		StagingDir: stagingDir,
		MarkerPath: markerPath,
		PublicKey:  publicKey,
		Limits:     BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16},
	})
	if err != nil {
		t.Fatalf("NewExecutor() returned an error: %v", err)
	}
	_, verified, err := executor.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify() returned an error: %v", err)
	}
	if verified.Version != staged.Version || verified.ManifestHash != staged.ManifestHash {
		t.Fatalf("verified = %#v, want version %q hash %q", verified, staged.Version, staged.ManifestHash)
	}
	if _, err := executor.Execute(context.Background()); !errors.Is(err, ErrApplyNotImplemented) {
		t.Fatalf("Execute() error = %v, want ErrApplyNotImplemented", err)
	}
}
