// Package update_e2e_test proves the full self-update lifecycle on a disposable
// host.
//
// The test runs inside a private user and mount namespace. It mounts disposable
// tmpfs filesystems over the fixed install, state, configuration, and systemd
// directories, installs the current version, publishes a signed newer bundle,
// checks, downloads, stages, applies, verifies readiness, and rolls back using
// the production nginx-guard-update helper. It never touches the developer or
// production host filesystem.
package update_e2e_test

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
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nginx-guard/nginx-guard/internal/store"
	"github.com/nginx-guard/nginx-guard/internal/store/sqlite"
	"github.com/nginx-guard/nginx-guard/internal/update"
)

const (
	// namespaceChildEnv marks the child process that runs inside the namespace.
	namespaceChildEnv = "NGINX_GUARD_UPDATE_E2E_CHILD"
	// helperPathEnv passes the prebuilt privileged helper to the child.
	helperPathEnv = "NGINX_GUARD_UPDATE_E2E_HELPER"
	// currentVersion is the version installed before the update.
	currentVersion = "v1.0.0"
	// nextVersion is the signed version published and applied by the test.
	nextVersion = "v1.1.0"
	// readinessAddress is the fixed loopback readiness endpoint the helper polls.
	readinessAddress = "127.0.0.1:9817"
)

// TestUpdateLifecycleEndToEnd runs the lifecycle in a disposable namespace.
//
// The parent builds the privileged helper and re-executes the test binary under
// unshare. The child mounts disposable tmpfs filesystems over the fixed paths
// and runs the lifecycle. A host without user namespaces skips the test rather
// than touching the developer or production host.
func TestUpdateLifecycleEndToEnd(t *testing.T) {
	if os.Getenv(namespaceChildEnv) == "1" {
		runLifecycle(t)
		return
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare is not available; the update lifecycle test requires a disposable mount namespace")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not available; the update lifecycle test builds the privileged helper")
	}
	probe, err := net.Listen("tcp", readinessAddress)
	if err != nil {
		t.Skipf("readiness address %s is unavailable: %v", readinessAddress, err)
	}
	_ = probe.Close()

	helperPath := buildHelper(t)
	command := exec.Command("unshare",
		"--user", "--map-root-user", "--mount", "--propagation", "private",
		os.Args[0], "-test.run=^TestUpdateLifecycleEndToEnd$", "-test.v")
	command.Env = helperEnvironment(map[string]string{
		namespaceChildEnv: "1",
		helperPathEnv:     helperPath,
	})
	output, err := command.CombinedOutput()
	if err == nil {
		if testing.Verbose() {
			t.Logf("disposable namespace lifecycle output:\n%s", output)
		}
		return
	}
	if isNamespaceUnavailable(output) {
		t.Skipf("private user/mount namespace is unavailable: %s", strings.TrimSpace(string(output)))
	}
	t.Fatalf("update lifecycle test failed in the private namespace: %v\n%s", err, output)
}

// buildHelper builds the privileged helper with a static Go toolchain so it can
// run after the child hides /etc behind a disposable tmpfs.
func buildHelper(t *testing.T) string {
	t.Helper()
	moduleRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	helperPath := filepath.Join(t.TempDir(), "nginx-guard-update")
	command := exec.Command("go", "build", "-buildvcs=false", "-o", helperPath, "./cmd/nginx-guard-update")
	command.Dir = moduleRoot
	command.Env = helperEnvironment(map[string]string{"CGO_ENABLED": "0"})
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("build privileged helper: %v\n%s", err, output)
	}
	return helperPath
}

// isNamespaceUnavailable reports whether the child failed because the host does
// not permit a private user or mount namespace.
func isNamespaceUnavailable(output []byte) bool {
	message := strings.ToLower(string(output))
	for _, marker := range []string{
		"operation not permitted",
		"permission denied",
		"unshare failed",
		"failed to mount",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// helperEnvironment returns the current environment with the supplied keys
// replaced, so a duplicate PATH entry cannot shadow the fake systemctl.
func helperEnvironment(extra map[string]string) []string {
	environment := make([]string, 0, len(os.Environ())+len(extra))
	for _, entry := range os.Environ() {
		key := strings.SplitN(entry, "=", 2)[0]
		if _, replaced := extra[key]; replaced {
			continue
		}
		environment = append(environment, entry)
	}
	for key, value := range extra {
		environment = append(environment, key+"="+value)
	}
	return environment
}

// runLifecycle installs the current version, publishes a signed newer bundle,
// checks, downloads, stages, applies, verifies readiness, and rolls back. It
// runs only inside the disposable namespace.
func runLifecycle(t *testing.T) {
	t.Helper()
	helperPath := os.Getenv(helperPathEnv)
	if helperPath == "" {
		t.Fatalf("%s is not set", helperPathEnv)
	}
	mountDisposableRoots(t)

	binDir := update.DefaultBinDir
	assetDir := update.DefaultAssetDir
	unitDir := update.DefaultUnitDir
	databasePath := update.DefaultDatabasePath
	backupDir := update.DefaultBackupDir
	stagingDir := filepath.Join("/var/lib/nginx-guard", "updates")
	publicKeyPath := update.DefaultPublicKeyPath
	manifestPath := filepath.Join("/var/lib/nginx-guard", "release.json")

	// Install the current version and seed durable state.
	installCurrentVersion(t, binDir, assetDir, unitDir)
	schemaVersion, migrationCount := seedDatabase(t, databasePath)
	beforeHash := fileHash(t, databasePath)

	// Publish a signed newer bundle and its manifest source.
	publicKey, privateKey := generateKeyPair(t)
	writePublicKey(t, publicKeyPath, publicKey)
	signedManifest, bundle := publishSignedBundle(t, manifestPath, privateKey, nextVersion, schemaVersion)

	// Check: the daemon-side checker must report the newer compatible release.
	checker, err := update.NewChecker(update.CheckerOptions{
		Client:         &http.Client{Timeout: 5 * time.Second},
		Source:         manifestPath,
		Channel:        update.ChannelStable,
		PublicKey:      publicKey,
		CurrentVersion: currentVersion,
		SchemaVersion:  schemaVersion,
		Arch:           runtime.GOOS + "/" + runtime.GOARCH,
	})
	if err != nil {
		t.Fatalf("NewChecker() returned an error: %v", err)
	}
	availability := checker.Check(context.Background())
	if availability.Status != update.AvailabilityAvailable {
		t.Fatalf("check status = %q (%s: %s), want %q", availability.Status, availability.Reason, availability.Detail, update.AvailabilityAvailable)
	}
	if availability.ManifestVersion != nextVersion {
		t.Fatalf("check manifest version = %q, want %q", availability.ManifestVersion, nextVersion)
	}

	// Download and stage: the stager must verify and stage the bundle atomically.
	stager, err := update.NewStager(update.StagerOptions{
		StagingDir:     stagingDir,
		Limits:         update.BundleLimits{MaxBundleBytes: 8 << 20, MaxFileBytes: 1 << 20},
		MaxBundleBytes: 8 << 20,
	})
	if err != nil {
		t.Fatalf("NewStager() returned an error: %v", err)
	}
	staged, err := stager.Stage(context.Background(), signedManifest, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("Stage() returned an error: %v", err)
	}
	if staged.Version != nextVersion {
		t.Fatalf("staged version = %q, want %q", staged.Version, nextVersion)
	}

	// The helper polls the fixed loopback readiness endpoint and runs systemctl.
	// The test provides a real HTTP readiness endpoint and a fake systemctl that
	// records the fixed service commands.
	daemonStartedPath := filepath.Join("/var/lib/nginx-guard", "daemon.started")
	systemctlLogPath := filepath.Join("/var/lib/nginx-guard", "systemctl.log")
	readinessRequests := startReadinessServer(t, daemonStartedPath)
	fakeBinDir := installFakeSystemctl(t)
	helperEnv := map[string]string{
		"PATH":                           fakeBinDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"NGINX_GUARD_E2E_SYSTEMCTL_LOG":  systemctlLogPath,
		"NGINX_GUARD_E2E_DAEMON_STARTED": daemonStartedPath,
	}

	// Apply: the helper re-verifies the marker and bundle, backs up the database,
	// swaps the versioned layout, restarts the daemon, waits for readiness, then
	// starts the WebUI.
	applyMarker := writeAuthorizationMarker(t, stagingDir, update.OperationApply, nextVersion, staged.ManifestHash)
	runHelper(t, helperPath, stagingDir, applyMarker, helperEnv)
	assertCurrentVersion(t, binDir, nextVersion)
	assertCurrentVersion(t, assetDir, nextVersion)
	assertResult(t, stagingDir, update.ApplyStateApplied, nextVersion, currentVersion)
	assertDatabaseUnchanged(t, databasePath, beforeHash)
	assertBackup(t, backupDir, beforeHash)
	assertServiceOrder(t, systemctlLogPath, []string{
		"stop nginx-guard-web.service",
		"stop nginx-guardd.service",
		"daemon-reload",
		"start nginx-guardd.service",
		"start nginx-guard-web.service",
	})
	if readinessRequests.Load() == 0 {
		t.Fatal("the readiness endpoint was never polled during apply")
	}
	assertUnitInstalled(t, unitDir, "nginx-guardd.service", nextVersion)
	assertVersionRetained(t, binDir, currentVersion, nextVersion)
	assertVersionRetained(t, assetDir, currentVersion, nextVersion)

	// Roll back: the helper restores the immediately previous versioned install,
	// backs up the database, restarts the daemon, waits for readiness, then
	// starts the WebUI.
	rollbackMarker := writeAuthorizationMarker(t, stagingDir, update.OperationRollback, nextVersion, staged.ManifestHash)
	runHelper(t, helperPath, stagingDir, rollbackMarker, helperEnv)
	assertCurrentVersion(t, binDir, currentVersion)
	assertCurrentVersion(t, assetDir, currentVersion)
	assertResult(t, stagingDir, update.ApplyStateRolledBack, currentVersion, nextVersion)
	assertDatabaseUnchanged(t, databasePath, beforeHash)
	assertBackup(t, backupDir, beforeHash)
	assertServiceOrder(t, systemctlLogPath, []string{
		"stop nginx-guard-web.service",
		"stop nginx-guardd.service",
		"start nginx-guardd.service",
		"start nginx-guard-web.service",
	})
	assertVersionRetained(t, binDir, currentVersion, nextVersion)
	assertVersionRetained(t, assetDir, currentVersion, nextVersion)

	// The database must be preserved and migrations must be forward-only: the
	// schema version and migration count are unchanged and the seeded rows
	// survive the apply and rollback.
	verifyDatabasePreserved(t, databasePath, schemaVersion, migrationCount)
}

// mountDisposableRoots mounts disposable tmpfs filesystems over the fixed
// install, state, configuration, and systemd directories. The mounts are
// private to the child's mount namespace and disappear when it exits.
func mountDisposableRoots(t *testing.T) {
	t.Helper()
	for _, root := range []string{"/var", "/usr/libexec", "/usr/share", "/etc"} {
		if err := unix.Mount("tmpfs", root, "tmpfs", 0, ""); err != nil {
			t.Fatalf("mount disposable tmpfs over %s: %v", root, err)
		}
	}
	for _, directory := range []string{
		"/var/lib/nginx-guard",
		"/var/backups/nginx-guard",
		"/usr/libexec/nginx-guard",
		"/usr/share/nginx-guard/web",
		"/etc/nginx-guard",
		"/etc/systemd/system",
	} {
		if err := os.MkdirAll(directory, 0o750); err != nil {
			t.Fatalf("create disposable directory %s: %v", directory, err)
		}
	}
}

// installCurrentVersion installs the current versioned layout and its units.
func installCurrentVersion(t *testing.T, binDir, assetDir, unitDir string) {
	t.Helper()
	binVersion := filepath.Join(binDir, "versions", currentVersion)
	assetVersion := filepath.Join(assetDir, "versions", currentVersion)
	for _, name := range []string{"nginx-guard", "nginx-guardd", "nginx-guard-web"} {
		writeFile(t, filepath.Join(binVersion, name), []byte("#!/bin/sh\necho "+currentVersion+"\n"), 0o755)
	}
	writeFile(t, filepath.Join(assetVersion, "index.html"), []byte("<html>"+currentVersion+"</html>\n"), 0o644)
	writeSymlink(t, filepath.Join(binDir, "current"), filepath.Join("versions", currentVersion))
	writeSymlink(t, filepath.Join(assetDir, "current"), filepath.Join("versions", currentVersion))
	writeFile(t, filepath.Join(unitDir, "nginx-guardd.service"), []byte("[Unit]\nDescription=nginx-guardd "+currentVersion+"\n"), 0o644)
	writeFile(t, filepath.Join(unitDir, "nginx-guard-web.service"), []byte("[Unit]\nDescription=nginx-guard-web "+currentVersion+"\n"), 0o644)
}

// seedDatabase creates the daemon database through the production migration
// runner and seeds durable state that must survive the update.
func seedDatabase(t *testing.T, databasePath string) (int, int) {
	t.Helper()
	ctx := context.Background()
	database, err := sqlite.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	repositories := sqlite.NewRepositories(database)
	now := time.Now().UTC()
	if err := repositories.Update.SetState(ctx, store.UpdateState{
		CurrentVersion: currentVersion,
		State:          store.UpdateStateIdle,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("seed update state: %v", err)
	}
	if err := repositories.Audit.Record(ctx, store.AuditRecord{
		ID:         "e2e-sentinel",
		OccurredAt: now,
		Actor:      "e2e",
		Operation:  "e2e.seed",
		TargetType: "e2e",
		TargetID:   "sentinel",
		Reason:     "seed",
	}); err != nil {
		t.Fatalf("seed audit record: %v", err)
	}
	if _, err := database.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatalf("checkpoint database: %v", err)
	}
	var schemaVersion, migrationCount int
	if err := database.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0), COUNT(*) FROM schema_migrations").Scan(&schemaVersion, &migrationCount); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	return schemaVersion, migrationCount
}

// verifyDatabasePreserved reopens the database through the production migration
// runner and confirms the schema did not change and the seeded rows survived.
func verifyDatabasePreserved(t *testing.T, databasePath string, schemaVersion, migrationCount int) {
	t.Helper()
	ctx := context.Background()
	database, err := sqlite.Open(ctx, databasePath)
	if err != nil {
		t.Fatalf("reopen database after rollback: %v", err)
	}
	defer database.Close()
	var gotVersion, gotCount int
	if err := database.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0), COUNT(*) FROM schema_migrations").Scan(&gotVersion, &gotCount); err != nil {
		t.Fatalf("read schema version after rollback: %v", err)
	}
	if gotVersion != schemaVersion || gotCount != migrationCount {
		t.Fatalf("schema version after rollback = %d/%d, want %d/%d (migrations must be forward-only)", gotVersion, gotCount, schemaVersion, migrationCount)
	}
	var sentinel int
	if err := database.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log WHERE id = 'e2e-sentinel'").Scan(&sentinel); err != nil {
		t.Fatalf("read sentinel audit record: %v", err)
	}
	if sentinel != 1 {
		t.Fatalf("sentinel audit record count = %d, want 1", sentinel)
	}
	repositories := sqlite.NewRepositories(database)
	state, err := repositories.Update.GetState(ctx)
	if err != nil {
		t.Fatalf("read update state after rollback: %v", err)
	}
	if state.CurrentVersion != currentVersion || state.State != store.UpdateStateIdle {
		t.Fatalf("update state after rollback = %#v, want current version %q and state %q", state, currentVersion, store.UpdateStateIdle)
	}
}

// generateKeyPair returns a throwaway Ed25519 release key pair.
func generateKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return publicKey, privateKey
}

// writePublicKey writes the pinned base64 public key the helper reads.
func writePublicKey(t *testing.T, path string, publicKey ed25519.PublicKey) {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(publicKey) + "\n"
	writeFile(t, path, []byte(encoded), 0o644)
}

// publishSignedBundle builds a signed bundle, writes its manifest source, and
// returns the signed manifest and the gzipped tar archive.
func publishSignedBundle(t *testing.T, manifestPath string, privateKey ed25519.PrivateKey, version string, schemaVersion int) (update.Manifest, []byte) {
	t.Helper()
	entries := requiredEntries(version)
	manifest := update.Manifest{
		SchemaVersion:    update.ManifestSchemaVersion,
		Version:          version,
		Commit:           "e2e-commit",
		BuildDate:        time.Now().UTC().Format(time.RFC3339),
		Channel:          update.ChannelStable,
		MinSchemaVersion: 1,
		MaxSchemaVersion: schemaVersion,
		Arch:             runtime.GOOS + "/" + runtime.GOARCH,
		Artifacts:        artifactsFor(entries),
	}
	signed, err := update.SignManifest(manifest, privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	manifestJSON, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	manifestJSON = append(manifestJSON, '\n')
	entries["release.json"] = manifestJSON
	entries["release.json.sig"] = []byte(signed.Signature + "\n")
	writeFile(t, manifestPath, manifestJSON, 0o644)
	return signed, buildBundle(t, entries)
}

// requiredEntries returns the allowlisted bundle entries with version-specific
// content so the newer bundle differs from the installed version.
func requiredEntries(version string) map[string][]byte {
	entries := make(map[string][]byte, len(update.RequiredBundleEntries)+2)
	for _, name := range update.RequiredBundleEntries {
		entries[name] = []byte("content of " + name + " " + version + "\n")
	}
	return entries
}

// artifactsFor computes the manifest artifacts for the supplied entries.
func artifactsFor(entries map[string][]byte) []update.Artifact {
	artifacts := make([]update.Artifact, 0, len(entries))
	for name, contents := range entries {
		sum := sha256.Sum256(contents)
		artifacts = append(artifacts, update.Artifact{
			Name:   name,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(contents)),
		})
	}
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	return artifacts
}

// buildBundle builds a deterministic gzipped tar archive from the entries.
func buildBundle(t *testing.T, entries map[string][]byte) []byte {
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
			t.Fatalf("write bundle header %s: %v", name, err)
		}
		if _, err := tarWriter.Write(contents); err != nil {
			t.Fatalf("write bundle entry %s: %v", name, err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close bundle tar: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close bundle gzip: %v", err)
	}
	return buffer.Bytes()
}

// writeAuthorizationMarker writes the bounded daemon authorization marker the
// helper trusts.
func writeAuthorizationMarker(t *testing.T, stagingDir, operation, version, manifestHash string) string {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("generate marker nonce: %v", err)
	}
	marker := update.AuthorizationMarker{
		SchemaVersion: update.AuthorizationMarkerSchemaVersion,
		Operation:     operation,
		Version:       version,
		ManifestHash:  manifestHash,
		Nonce:         base64.RawURLEncoding.EncodeToString(nonce),
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Actor:         "admin",
	}
	contents, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		t.Fatalf("encode authorization marker: %v", err)
	}
	path := filepath.Join(stagingDir, update.AuthorizationMarkerName)
	writeFile(t, path, append(contents, '\n'), 0o600)
	return path
}

// startReadinessServer serves the fixed loopback readiness endpoint the helper
// polls. It returns 200 only after the fake systemctl has started the daemon.
func startReadinessServer(t *testing.T, daemonStartedPath string) *atomic.Int64 {
	t.Helper()
	listener, err := net.Listen("tcp", readinessAddress)
	if err != nil {
		t.Fatalf("listen on readiness address %s: %v", readinessAddress, err)
	}
	var requests atomic.Int64
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if _, err := os.Stat(daemonStartedPath); err == nil {
			writer.WriteHeader(http.StatusOK)
			return
		}
		writer.WriteHeader(http.StatusServiceUnavailable)
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	return &requests
}

// installFakeSystemctl installs a fixed-argument systemctl stand-in that records
// the service commands and tracks whether the daemon is running.
func installFakeSystemctl(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	script := `#!/bin/sh
set -eu
log="${NGINX_GUARD_E2E_SYSTEMCTL_LOG:?}"
started="${NGINX_GUARD_E2E_DAEMON_STARTED:?}"
printf '%s\n' "$*" >> "$log"
case "$1" in
  stop)
    if [ "${2:-}" = "nginx-guardd.service" ]; then rm -f "$started"; fi
    ;;
  start)
    if [ "${2:-}" = "nginx-guardd.service" ]; then : > "$started"; fi
    ;;
  daemon-reload)
    ;;
  *)
    echo "unexpected systemctl invocation: $*" >&2
    exit 1
    ;;
esac
`
	writeFile(t, filepath.Join(directory, "systemctl"), []byte(script), 0o755)
	return directory
}

// runHelper runs the privileged helper with the fixed arguments and asserts it
// completed the verified operation.
func runHelper(t *testing.T, helperPath, stagingDir, markerPath string, extraEnv map[string]string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, helperPath, "--staging-dir", stagingDir, "--marker", markerPath)
	command.Env = helperEnvironment(extraEnv)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("run privileged helper: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "completed update operation") {
		t.Fatalf("helper output = %q, want a completion message", output)
	}
	t.Logf("privileged helper: %s", strings.TrimSpace(string(output)))
}

// assertCurrentVersion asserts the current symlink points at the wanted version.
func assertCurrentVersion(t *testing.T, root, want string) {
	t.Helper()
	target, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		t.Fatalf("read current symlink under %s: %v", root, err)
	}
	if filepath.Base(target) != want {
		t.Fatalf("current version under %s = %q, want %q", root, target, want)
	}
}

// assertResult asserts the bounded helper result file.
func assertResult(t *testing.T, stagingDir, state, version, previous string) {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(stagingDir, update.ResultFileName))
	if err != nil {
		t.Fatalf("read helper result: %v", err)
	}
	var result update.ApplyResult
	if err := json.Unmarshal(contents, &result); err != nil {
		t.Fatalf("decode helper result: %v", err)
	}
	if result.SchemaVersion != update.ApplyResultSchemaVersion {
		t.Fatalf("result schema version = %d, want %d", result.SchemaVersion, update.ApplyResultSchemaVersion)
	}
	if result.State != state || result.Version != version || result.PreviousVersion != previous {
		t.Fatalf("result = %#v, want state %q version %q previous %q", result, state, version, previous)
	}
}

// assertDatabaseUnchanged asserts the helper did not modify the live database.
func assertDatabaseUnchanged(t *testing.T, databasePath, wantHash string) {
	t.Helper()
	if got := fileHash(t, databasePath); got != wantHash {
		t.Fatalf("database hash = %s, want %s (the update helper must not modify the database)", got, wantHash)
	}
}

// assertBackup asserts the helper created a byte-identical database backup.
func assertBackup(t *testing.T, backupDir, wantHash string) {
	t.Helper()
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("the update helper did not create a database backup")
	}
	found := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		backupPath := filepath.Join(backupDir, entry.Name(), filepath.Base(update.DefaultDatabasePath))
		if _, err := os.Stat(backupPath); err != nil {
			continue
		}
		found = true
		if got := fileHash(t, backupPath); got != wantHash {
			t.Fatalf("backup database hash = %s, want %s", got, wantHash)
		}
	}
	if !found {
		t.Fatalf("no database backup found under %s", backupDir)
	}
}

// assertServiceOrder asserts the last service commands match the expected order.
func assertServiceOrder(t *testing.T, logPath string, expected []string) {
	t.Helper()
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read systemctl log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) < len(expected) {
		t.Fatalf("systemctl log has %d entries, want at least %d: %v", len(lines), len(expected), lines)
	}
	actual := lines[len(lines)-len(expected):]
	for index := range expected {
		if actual[index] != expected[index] {
			t.Fatalf("systemctl order = %v, want %v", actual, expected)
		}
	}
}

// assertUnitInstalled asserts the helper installed the newer unit file.
func assertUnitInstalled(t *testing.T, unitDir, name, version string) {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(unitDir, name))
	if err != nil {
		t.Fatalf("read installed unit %s: %v", name, err)
	}
	if !strings.Contains(string(contents), version) {
		t.Fatalf("installed unit %s does not contain version %q: %s", name, version, contents)
	}
}

// assertVersionRetained asserts retention kept the supplied version directories.
func assertVersionRetained(t *testing.T, root string, versions ...string) {
	t.Helper()
	for _, version := range versions {
		info, err := os.Stat(filepath.Join(root, "versions", version))
		if err != nil {
			t.Fatalf("version %q is not retained under %s: %v", version, root, err)
		}
		if !info.IsDir() {
			t.Fatalf("version %q under %s is not a directory", version, root)
		}
	}
}

// writeFile creates the parent directories and writes a file with the mode.
func writeFile(t *testing.T, path string, contents []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("create directory for %s: %v", path, err)
	}
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// writeSymlink creates or replaces a symlink.
func writeSymlink(t *testing.T, linkPath, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o750); err != nil {
		t.Fatalf("create directory for %s: %v", linkPath, err)
	}
	if err := os.Remove(linkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove existing symlink %s: %v", linkPath, err)
	}
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("create symlink %s: %v", linkPath, err)
	}
}

// fileHash returns the SHA-256 of a file.
func fileHash(t *testing.T, path string) string {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(contents)
	return hex.EncodeToString(sum[:])
}
