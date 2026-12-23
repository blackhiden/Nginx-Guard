package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
	"github.com/nginx-guard/nginx-guard/internal/update"
)

// buildSignedStagedBundle stages a valid signed bundle and returns the signed
// manifest, the base64 public key, and the staged version directory.
func buildSignedStagedBundle(t *testing.T, stagingDir string) (update.Manifest, string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	entries := make(map[string][]byte, len(update.RequiredBundleEntries)+2)
	for _, name := range update.RequiredBundleEntries {
		entries[name] = []byte("content of " + name)
	}
	manifest := update.Manifest{
		SchemaVersion:    update.ManifestSchemaVersion,
		Version:          "v1.1.0",
		Commit:           "0123456789abcdef",
		BuildDate:        "2026-12-13T00:00:00Z",
		Channel:          update.ChannelStable,
		MinSchemaVersion: 1,
		MaxSchemaVersion: 5,
		Arch:             "linux/amd64",
	}
	for name, contents := range entries {
		sum := sha256.Sum256(contents)
		manifest.Artifacts = append(manifest.Artifacts, update.Artifact{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(contents))})
	}
	sort.Slice(manifest.Artifacts, func(left, right int) bool {
		return manifest.Artifacts[left].Name < manifest.Artifacts[right].Name
	})
	signed, err := update.SignManifest(manifest, privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	manifestJSON, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	entries["release.json"] = append(manifestJSON, '\n')
	entries["release.json.sig"] = []byte(signed.Signature + "\n")
	bundle := buildTestBundle(t, entries)
	stager, err := update.NewStager(update.StagerOptions{
		StagingDir: stagingDir,
		Limits:     update.BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16},
	})
	if err != nil {
		t.Fatalf("NewStager() returned an error: %v", err)
	}
	staged, err := stager.Stage(context.Background(), signed, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("stage bundle: %v", err)
	}
	return signed, base64.StdEncoding.EncodeToString(publicKey), staged.Path
}

// buildTestBundle builds a gzipped tar archive from the supplied entries.
func buildTestBundle(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		contents := entries[name]
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(contents)), Typeflag: tar.TypeReg}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// newUpdateTestDaemon builds a daemon with the opt-in update feature enabled.
func newUpdateTestDaemon(t *testing.T, stagingDir, publicKey string) *Daemon {
	t.Helper()
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
		Update: config.UpdateConfig{
			Enabled:          true,
			ManifestURL:      "https://releases.example.test/nginx-guard/release.json",
			Channel:          "stable",
			StagingDir:       stagingDir,
			MaxBundleBytes:   1 << 20,
			MaxManifestBytes: 1 << 20,
			PublicKey:        publicKey,
		},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	return daemon
}

// newUpdateTestDaemonAt builds a daemon with the opt-in update feature enabled
// against a fixed database path so a test can simulate a restart.
func newUpdateTestDaemonAt(t *testing.T, databasePath, stagingDir, publicKey string) *Daemon {
	t.Helper()
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: databasePath},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
		Update: config.UpdateConfig{
			Enabled:          true,
			ManifestURL:      "https://releases.example.test/nginx-guard/release.json",
			Channel:          "stable",
			StagingDir:       stagingDir,
			MaxBundleBytes:   1 << 20,
			MaxManifestBytes: 1 << 20,
			PublicKey:        publicKey,
		},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	return daemon
}

// setStagedState records a verified staged bundle in durable update state.
func setStagedState(t *testing.T, daemon *Daemon, version, stagedPath string) {
	t.Helper()
	if err := daemon.repositories.Update.SetState(context.Background(), store.UpdateState{
		CurrentVersion: "v1.0.0",
		StagedVersion:  version,
		StagedPath:     stagedPath,
		StagedSHA256:   strings.Repeat("a", 64),
		State:          store.UpdateStateStaged,
		LastCheckAt:    time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SetState() returned an error: %v", err)
	}
}

// setAppliedState records a successfully applied version in durable update state.
func setAppliedState(t *testing.T, daemon *Daemon, version string) {
	t.Helper()
	if err := daemon.repositories.Update.SetState(context.Background(), store.UpdateState{
		CurrentVersion: version,
		State:          store.UpdateStateApplied,
		LastCheckAt:    time.Now().UTC(),
		UpdatedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SetState() returned an error: %v", err)
	}
}

func TestRollbackUpdateWritesRollbackMarker(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, _ := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setAppliedState(t, daemon, manifest.Version)

	result, err := daemon.RollbackUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-1", true)
	if err != nil {
		t.Fatalf("RollbackUpdate() returned an error: %v", err)
	}
	if result.State != store.UpdateStateApplying || result.Version != manifest.Version {
		t.Fatalf("RollbackUpdate() = %#v, want applying %s", result, manifest.Version)
	}

	markerPath := filepath.Join(stagingDir, update.AuthorizationMarkerName)
	contents, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read authorization marker: %v", err)
	}
	marker, err := update.ParseAuthorizationMarker(contents)
	if err != nil {
		t.Fatalf("ParseAuthorizationMarker() returned an error: %v", err)
	}
	if err := marker.Validate(); err != nil {
		t.Fatalf("marker.Validate() returned an error: %v", err)
	}
	if marker.Operation != update.OperationRollback {
		t.Fatalf("marker operation = %q, want %q", marker.Operation, update.OperationRollback)
	}
	if marker.Version != manifest.Version {
		t.Fatalf("marker version = %q, want %q", marker.Version, manifest.Version)
	}
	if marker.ManifestHash != result.ManifestHash {
		t.Fatalf("marker manifest hash = %q, want %q", marker.ManifestHash, result.ManifestHash)
	}

	state, err := daemon.repositories.Update.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if state.State != store.UpdateStateApplying {
		t.Fatalf("durable state = %q, want %q", state.State, store.UpdateStateApplying)
	}
	var operation string
	if err := daemon.database.QueryRow("SELECT operation FROM audit_log WHERE operation = 'update.rollback'").Scan(&operation); err != nil {
		t.Fatalf("read update.rollback audit: %v", err)
	}
}

func TestRollbackUpdateRequiresAppliedState(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, stagedPath := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setStagedState(t, daemon, manifest.Version, stagedPath)

	if _, err := daemon.RollbackUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); !errors.Is(err, ErrUpdateNotApplied) {
		t.Fatalf("RollbackUpdate() error = %v, want ErrUpdateNotApplied", err)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists without an applied update: %v", err)
	}
}

func TestRollbackUpdateRequiresExplicitConfirmation(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, _ := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setAppliedState(t, daemon, manifest.Version)

	if _, err := daemon.RollbackUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", false); !errors.Is(err, ErrUpdateConfirmationRequired) {
		t.Fatalf("RollbackUpdate() error = %v, want ErrUpdateConfirmationRequired", err)
	}
}

func TestApplyUpdateWritesBoundedAuthorizationMarker(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, stagedPath := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setStagedState(t, daemon, manifest.Version, stagedPath)

	result, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-1", true)
	if err != nil {
		t.Fatalf("ApplyUpdate() returned an error: %v", err)
	}
	if result.State != store.UpdateStateApplying || result.Version != manifest.Version {
		t.Fatalf("ApplyUpdate() = %#v, want applying %s", result, manifest.Version)
	}

	markerPath := filepath.Join(stagingDir, update.AuthorizationMarkerName)
	contents, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read authorization marker: %v", err)
	}
	marker, err := update.ParseAuthorizationMarker(contents)
	if err != nil {
		t.Fatalf("ParseAuthorizationMarker() returned an error: %v", err)
	}
	if err := marker.Validate(); err != nil {
		t.Fatalf("marker.Validate() returned an error: %v", err)
	}
	if marker.SchemaVersion != update.AuthorizationMarkerSchemaVersion {
		t.Fatalf("marker schema version = %d", marker.SchemaVersion)
	}
	if marker.Operation != update.OperationApply {
		t.Fatalf("marker operation = %q, want %q", marker.Operation, update.OperationApply)
	}
	if marker.Version != manifest.Version {
		t.Fatalf("marker version = %q, want %q", marker.Version, manifest.Version)
	}
	if marker.ManifestHash != result.ManifestHash {
		t.Fatalf("marker manifest hash = %q, want %q", marker.ManifestHash, result.ManifestHash)
	}
	if marker.Actor != "user:admin" {
		t.Fatalf("marker actor = %q, want user:admin", marker.Actor)
	}
	if marker.Nonce == "" || len(marker.Nonce) > 128 {
		t.Fatalf("marker nonce is not bounded: %q", marker.Nonce)
	}
	if _, err := time.Parse(time.RFC3339, marker.IssuedAt); err != nil {
		t.Fatalf("marker issued_at is not RFC3339: %v", err)
	}
	info, err := os.Stat(markerPath)
	if err != nil {
		t.Fatalf("stat authorization marker: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("marker permissions = %o, want 600", info.Mode().Perm())
	}
	if info.Size() > update.DefaultMaxMarkerBytes {
		t.Fatalf("marker size = %d, exceeds the bound", info.Size())
	}

	state, err := daemon.repositories.Update.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if state.State != store.UpdateStateApplying {
		t.Fatalf("durable state = %q, want %q", state.State, store.UpdateStateApplying)
	}
	var operation string
	if err := daemon.database.QueryRow("SELECT operation FROM audit_log WHERE operation = 'update.apply'").Scan(&operation); err != nil {
		t.Fatalf("read update.apply audit: %v", err)
	}
}

func TestApplyUpdateRequiresExplicitConfirmation(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, stagedPath := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setStagedState(t, daemon, manifest.Version, stagedPath)

	if _, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", false); !errors.Is(err, ErrUpdateConfirmationRequired) {
		t.Fatalf("ApplyUpdate() error = %v, want ErrUpdateConfirmationRequired", err)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists without confirmation: %v", err)
	}
}

func TestApplyUpdateRequiresStagedBundle(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	_, publicKey, _ := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)

	if _, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); !errors.Is(err, ErrUpdateNotStaged) {
		t.Fatalf("ApplyUpdate() error = %v, want ErrUpdateNotStaged", err)
	}
}

func TestApplyUpdateRejectsTamperedStagedBundle(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, stagedPath := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setStagedState(t, daemon, manifest.Version, stagedPath)

	if err := os.WriteFile(filepath.Join(stagedPath, "bin", "nginx-guard"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper staged artifact: %v", err)
	}
	if _, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); err == nil {
		t.Fatal("ApplyUpdate() accepted a tampered staged bundle")
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists after a failed re-verification: %v", err)
	}
}

func TestApplyUpdateRejectsStagedPathOutsideStagingDirectory(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	manifest, publicKey, _ := buildSignedStagedBundle(t, stagingDir)
	daemon := newUpdateTestDaemon(t, stagingDir, publicKey)
	setStagedState(t, daemon, manifest.Version, filepath.Join(t.TempDir(), "outside"))

	if _, err := daemon.ApplyUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); err == nil {
		t.Fatal("ApplyUpdate() accepted a staged path outside the staging directory")
	}
}

func TestDaemonRecoversUpdateResultOnRestart(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	databasePath := filepath.Join(t.TempDir(), "guard.db")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(publicKey)

	// First start: no result file.
	first := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	if err := first.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}

	// The privileged helper writes the result file while the daemon is stopped.
	result := update.ApplyResult{
		SchemaVersion:   update.ApplyResultSchemaVersion,
		Operation:       update.OperationApply,
		Version:         "v1.1.0",
		PreviousVersion: "v1.0.0",
		State:           update.ApplyStateApplied,
		Detail:          "applied",
		CompletedAt:     "2026-12-13T12:00:00Z",
	}
	contents, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	resultPath := filepath.Join(stagingDir, update.ResultFileName)
	if err := os.WriteFile(resultPath, contents, 0o600); err != nil {
		t.Fatalf("write result: %v", err)
	}

	// Second start: the daemon records the result and removes the file.
	second := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	state, err := second.repositories.Update.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if state.State != store.UpdateStateApplied || state.CurrentVersion != "v1.1.0" {
		t.Fatalf("recovered update state = %#v", state)
	}
	history, err := second.repositories.Update.ListHistory(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListHistory() returned an error: %v", err)
	}
	if len(history) != 1 || history[0].State != store.UpdateStateApplied || history[0].ToVersion != "v1.1.0" {
		t.Fatalf("recovered update history = %#v", history)
	}
	if count := countUpdateResultAudit(t, second); count != 1 {
		t.Fatalf("update.result audit count = %d, want 1", count)
	}
	if _, err := os.Stat(resultPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("result file still exists after recovery: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}

	// Third start: no result file, so no duplicate history or audit.
	third := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	history, err = third.repositories.Update.ListHistory(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListHistory() after restart returned an error: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("update history after restart = %#v, want one record", history)
	}
	if count := countUpdateResultAudit(t, third); count != 1 {
		t.Fatalf("update.result audit count after restart = %d, want 1", count)
	}
}

func TestDaemonRecoversRolledBackResult(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	databasePath := filepath.Join(t.TempDir(), "guard.db")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(publicKey)

	first := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	if err := first.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}
	result := update.ApplyResult{
		SchemaVersion:   update.ApplyResultSchemaVersion,
		Operation:       update.OperationRollback,
		Version:         "v1.0.0",
		PreviousVersion: "v1.1.0",
		State:           update.ApplyStateRolledBack,
		Detail:          "restored previous version",
		CompletedAt:     "2026-12-13T12:00:00Z",
	}
	contents, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagingDir, update.ResultFileName), contents, 0o600); err != nil {
		t.Fatalf("write result: %v", err)
	}

	second := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	state, err := second.repositories.Update.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if state.State != store.UpdateStateRolledBack || state.CurrentVersion != "v1.0.0" {
		t.Fatalf("recovered rolled-back state = %#v", state)
	}
	history, err := second.repositories.Update.ListHistory(context.Background(), 10)
	if err != nil {
		t.Fatalf("ListHistory() returned an error: %v", err)
	}
	if len(history) != 1 || history[0].State != store.UpdateStateRolledBack || history[0].FromVersion != "v1.1.0" || history[0].ToVersion != "v1.0.0" {
		t.Fatalf("recovered rolled-back history = %#v", history)
	}
}

func countUpdateResultAudit(t *testing.T, daemon *Daemon) int {
	t.Helper()
	var count int
	if err := daemon.database.QueryRow("SELECT COUNT(*) FROM audit_log WHERE operation = 'update.result'").Scan(&count); err != nil {
		t.Fatalf("count update.result audit: %v", err)
	}
	return count
}

func TestParseUpdateResultSanitizesPathsAndRejectsUnsupportedState(t *testing.T) {
	t.Parallel()

	result := update.ApplyResult{
		SchemaVersion:   update.ApplyResultSchemaVersion,
		Operation:       update.OperationApply,
		Version:         "v1.1.0",
		PreviousVersion: "v1.0.0",
		State:           update.ApplyStateFailed,
		Detail:          "install bundle: open /usr/libexec/nginx-guard/versions/v1.1.0: permission denied",
		CompletedAt:     "2026-12-13T12:00:00Z",
	}
	contents, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	parsed, err := parseUpdateResult(contents)
	if err != nil {
		t.Fatalf("parseUpdateResult() returned an error: %v", err)
	}
	if strings.Contains(parsed.Detail, "/usr/libexec") {
		t.Fatalf("parsed detail still contains a path: %q", parsed.Detail)
	}
	if !strings.Contains(parsed.Detail, "<path>") {
		t.Fatalf("parsed detail = %q, want a path placeholder", parsed.Detail)
	}

	unsupported := result
	unsupported.State = "unknown"
	contents, err = json.Marshal(unsupported)
	if err != nil {
		t.Fatalf("encode unsupported result: %v", err)
	}
	if _, err := parseUpdateResult(contents); err == nil {
		t.Fatal("parseUpdateResult() accepted an unsupported state")
	}
}

func TestDaemonRecoversFailedUpdateResult(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	databasePath := filepath.Join(t.TempDir(), "guard.db")
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encodedKey := base64.StdEncoding.EncodeToString(publicKey)

	first := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	if err := first.Close(); err != nil {
		t.Fatalf("Close() returned an error: %v", err)
	}
	result := update.ApplyResult{
		SchemaVersion:   update.ApplyResultSchemaVersion,
		Operation:       update.OperationApply,
		Version:         "v1.1.0",
		PreviousVersion: "v1.0.0",
		State:           update.ApplyStateFailed,
		Detail:          "readiness gate failed",
		CompletedAt:     "2026-12-13T12:00:00Z",
	}
	contents, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagingDir, update.ResultFileName), contents, 0o600); err != nil {
		t.Fatalf("write result: %v", err)
	}

	second := newUpdateTestDaemonAt(t, databasePath, stagingDir, encodedKey)
	state, err := second.repositories.Update.GetState(context.Background())
	if err != nil {
		t.Fatalf("GetState() returned an error: %v", err)
	}
	if state.State != store.UpdateStateFailed || state.CurrentVersion != "v1.0.0" || state.LastError != "readiness gate failed" {
		t.Fatalf("recovered failed state = %#v", state)
	}
}

// writeLocalRelease writes a signed manifest and its conventional bundle next
// to each other so the checker can derive the bundle source from the manifest.
func writeLocalRelease(t *testing.T, directory string) (string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	entries := make(map[string][]byte, len(update.RequiredBundleEntries)+2)
	for _, name := range update.RequiredBundleEntries {
		entries[name] = []byte("content of " + name)
	}
	manifest := update.Manifest{
		SchemaVersion:    update.ManifestSchemaVersion,
		Version:          "v1.1.0",
		Commit:           "0123456789abcdef",
		BuildDate:        "2026-12-13T00:00:00Z",
		Channel:          update.ChannelStable,
		MinSchemaVersion: 1,
		MaxSchemaVersion: 5,
		Arch:             "linux/amd64",
	}
	for name, contents := range entries {
		sum := sha256.Sum256(contents)
		manifest.Artifacts = append(manifest.Artifacts, update.Artifact{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(contents))})
	}
	sort.Slice(manifest.Artifacts, func(left, right int) bool {
		return manifest.Artifacts[left].Name < manifest.Artifacts[right].Name
	})
	signed, err := update.SignManifest(manifest, privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	manifestJSON, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	entries["release.json"] = append(manifestJSON, '\n')
	entries["release.json.sig"] = []byte(signed.Signature + "\n")
	bundle := buildTestBundle(t, entries)
	manifestPath := filepath.Join(directory, "release.json")
	if err := os.WriteFile(manifestPath, append(manifestJSON, '\n'), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	bundlePath := filepath.Join(directory, "nginx-guard-v1.1.0-linux-amd64.tar.gz")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	return manifestPath, base64.StdEncoding.EncodeToString(publicKey)
}

func newAutoUpdateTestDaemon(t *testing.T, manifestPath, stagingDir, publicKey string) *Daemon {
	t.Helper()
	configuration := config.Config{
		Runtime: config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
		Policy:  config.PolicyConfig{DefaultBanDuration: time.Minute, MaximumActiveBans: 1},
		Update: config.UpdateConfig{
			Enabled:          true,
			ManifestURL:      manifestPath,
			Channel:          "stable",
			StagingDir:       stagingDir,
			MaxBundleBytes:   1 << 20,
			MaxManifestBytes: 1 << 20,
			PublicKey:        publicKey,
		},
	}
	daemon, err := New(context.Background(), configuration)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	return daemon
}

func waitForUpdateState(t *testing.T, daemon *Daemon, want string) store.UpdateState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, err := daemon.repositories.Update.GetState(context.Background())
		if err != nil {
			t.Fatalf("GetState() returned an error: %v", err)
		}
		if state.State == want {
			return state
		}
		if state.State == store.UpdateStateFailed && want != store.UpdateStateFailed {
			t.Fatalf("auto update failed: %#v", state)
		}
		if time.Now().After(deadline) {
			t.Fatalf("auto update did not reach %q: %#v", want, state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitForFile polls until the file exists and returns its contents. The
// authorization marker is written after the durable state moves to applying,
// so a test that observes the state must still wait for the marker.
func waitForFile(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		contents, err := os.ReadFile(path)
		if err == nil {
			return contents
		}
		if time.Now().After(deadline) {
			t.Fatalf("read %s: %v", filepath.Base(path), err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAutoUpdateDownloadsStagesAndAuthorizesApply(t *testing.T) {
	t.Parallel()

	releaseDir := t.TempDir()
	manifestPath, publicKey := writeLocalRelease(t, releaseDir)
	stagingDir := t.TempDir()
	daemon := newAutoUpdateTestDaemon(t, manifestPath, stagingDir, publicKey)

	result, err := daemon.AutoUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-1", true)
	if err != nil {
		t.Fatalf("AutoUpdate() returned an error: %v", err)
	}
	if result.State != store.UpdateStateChecking {
		t.Fatalf("AutoUpdate() = %#v, want checking", result)
	}
	state := waitForUpdateState(t, daemon, store.UpdateStateApplying)
	if state.StagedVersion != "v1.1.0" {
		t.Fatalf("applying state = %#v, want staged v1.1.0", state)
	}
	contents := waitForFile(t, filepath.Join(stagingDir, update.AuthorizationMarkerName))
	marker, err := update.ParseAuthorizationMarker(contents)
	if err != nil {
		t.Fatalf("ParseAuthorizationMarker() returned an error: %v", err)
	}
	if marker.Operation != update.OperationApply || marker.Version != "v1.1.0" {
		t.Fatalf("marker = %#v, want apply v1.1.0", marker)
	}
}

func TestAutoUpdateRequiresExplicitConfirmation(t *testing.T) {
	t.Parallel()

	releaseDir := t.TempDir()
	manifestPath, publicKey := writeLocalRelease(t, releaseDir)
	stagingDir := t.TempDir()
	daemon := newAutoUpdateTestDaemon(t, manifestPath, stagingDir, publicKey)

	if _, err := daemon.AutoUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", false); !errors.Is(err, ErrUpdateConfirmationRequired) {
		t.Fatalf("AutoUpdate() error = %v, want ErrUpdateConfirmationRequired", err)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists without confirmation: %v", err)
	}
}

func TestAutoUpdateRecordsFailureWhenBundleIsMissing(t *testing.T) {
	t.Parallel()

	releaseDir := t.TempDir()
	manifestPath, publicKey := writeLocalRelease(t, releaseDir)
	if err := os.Remove(filepath.Join(releaseDir, "nginx-guard-v1.1.0-linux-amd64.tar.gz")); err != nil {
		t.Fatalf("remove bundle: %v", err)
	}
	stagingDir := t.TempDir()
	daemon := newAutoUpdateTestDaemon(t, manifestPath, stagingDir, publicKey)

	if _, err := daemon.AutoUpdate(context.Background(), mitigation.Actor{ID: "user:admin"}, "request", true); err != nil {
		t.Fatalf("AutoUpdate() returned an error: %v", err)
	}
	state := waitForUpdateState(t, daemon, store.UpdateStateFailed)
	if state.LastError == "" {
		t.Fatalf("failed state = %#v, want a stable error detail", state)
	}
	if _, err := os.Stat(filepath.Join(stagingDir, update.AuthorizationMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("authorization marker exists after a failed download: %v", err)
	}
}

// TestUpdateErrorCode verifies that durable last-error details map to stable,
// non-sensitive codes and never leak a path or a raw error string.
func TestUpdateErrorCode(t *testing.T) {
	cases := []struct {
		detail string
		want   string
	}{
		{"", ""},
		{"manifest request timed out", update.ReasonRequestTimeout},
		{"manifest signature is invalid", update.ReasonSignatureInvalid},
		{"manifest channel \"prerelease\" is not accepted by configured channel \"stable\"", update.ReasonChannelMismatch},
		{"version \"v1.1.0\" is newer than \"v1.0.0\"", update.ReasonNewerAvailable},
		{"readiness gate failed", "readiness_failed"},
		{"open /var/lib/nginx-guard/updates/versions/v1.1.0: permission denied", "permission_denied"},
		{"unexpected failure", "update_failed"},
	}
	for _, testCase := range cases {
		if got := updateErrorCode(testCase.detail); got != testCase.want {
			t.Errorf("updateErrorCode(%q) = %q, want %q", testCase.detail, got, testCase.want)
		}
	}
}
