package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// stageSignedBundle stages a valid signed bundle and returns the staging
// directory, the staged version directory, and the signed manifest.
func stageSignedBundle(t *testing.T, privateKey ed25519.PrivateKey) (string, string, Manifest) {
	t.Helper()
	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	signed, err := SignManifest(manifest, privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	manifestJSON, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	entries["release.json"] = append(manifestJSON, '\n')
	entries["release.json.sig"] = []byte(signed.Signature + "\n")
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})
	staged, err := stager.Stage(context.Background(), signed, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("stage bundle: %v", err)
	}
	return stagingDir, staged.Path, signed
}

// writeMarker writes an authorization marker into the staging directory.
func writeMarker(t *testing.T, stagingDir, operation, version, manifestHash string, issuedAt time.Time) string {
	t.Helper()
	marker := AuthorizationMarker{
		SchemaVersion: AuthorizationMarkerSchemaVersion,
		Operation:     operation,
		Version:       version,
		ManifestHash:  manifestHash,
		Nonce:         "nonce-123",
		IssuedAt:      issuedAt.UTC().Format(time.RFC3339),
		Actor:         "admin",
	}
	contents, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		t.Fatalf("encode marker: %v", err)
	}
	path := filepath.Join(stagingDir, AuthorizationMarkerName)
	if err := os.WriteFile(path, append(contents, '\n'), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	return path
}

func newTestExecutor(t *testing.T, stagingDir, markerPath string, publicKey ed25519.PublicKey, now time.Time) *Executor {
	t.Helper()
	executor, err := NewExecutor(ExecutorOptions{
		StagingDir: stagingDir,
		MarkerPath: markerPath,
		PublicKey:  publicKey,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewExecutor() returned an error: %v", err)
	}
	return executor
}

func manifestHashForTest(t *testing.T, manifest Manifest) string {
	t.Helper()
	hash, err := manifestHash(manifest)
	if err != nil {
		t.Fatalf("manifest hash: %v", err)
	}
	return hash
}

func TestExecutorVerifiesStagedBundle(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)
	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)

	marker, verified, err := executor.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify() rejected a valid marker and bundle: %v", err)
	}
	if marker.Operation != OperationApply {
		t.Fatalf("marker operation = %q, want %q", marker.Operation, OperationApply)
	}
	if verified.Version != manifest.Version {
		t.Fatalf("verified version = %q, want %q", verified.Version, manifest.Version)
	}
	if verified.Path != stagedPath {
		t.Fatalf("verified path = %q, want %q", verified.Path, stagedPath)
	}
	if verified.ManifestHash != hash {
		t.Fatalf("verified manifest hash = %q, want %q", verified.ManifestHash, hash)
	}
	if len(verified.Artifacts) != len(manifest.Artifacts) {
		t.Fatalf("verified artifacts = %d, want %d", len(verified.Artifacts), len(manifest.Artifacts))
	}
}

func TestExecutorRejectsInvalidMarker(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()

	cases := map[string]struct {
		contents []byte
		write    bool
	}{
		"missing marker": {write: false},
		"malformed json": {contents: []byte("{"), write: true},
		"unknown field":  {contents: []byte(`{"schema_version":1,"operation":"apply","version":"v1.2.3","manifest_hash":"` + hash + `","nonce":"n","issued_at":"` + now.UTC().Format(time.RFC3339) + `","actor":"a","extra":true}`), write: true},
		"wrong schema":   {contents: markerJSON(t, func(m *AuthorizationMarker) { m.SchemaVersion = 99 }), write: true},
		"bad operation":  {contents: markerJSON(t, func(m *AuthorizationMarker) { m.Operation = "delete" }), write: true},
		"bad version":    {contents: markerJSON(t, func(m *AuthorizationMarker) { m.Version = "not-a-version" }), write: true},
		"bad hash":       {contents: markerJSON(t, func(m *AuthorizationMarker) { m.ManifestHash = "abc" }), write: true},
		"empty nonce":    {contents: markerJSON(t, func(m *AuthorizationMarker) { m.Nonce = "" }), write: true},
		"empty actor":    {contents: markerJSON(t, func(m *AuthorizationMarker) { m.Actor = "" }), write: true},
		"bad issued_at":  {contents: markerJSON(t, func(m *AuthorizationMarker) { m.IssuedAt = "yesterday" }), write: true},
		"stale marker":   {contents: markerJSON(t, func(m *AuthorizationMarker) { m.IssuedAt = now.Add(-time.Hour).UTC().Format(time.RFC3339) }), write: true},
		"future marker":  {contents: markerJSON(t, func(m *AuthorizationMarker) { m.IssuedAt = now.Add(time.Hour).UTC().Format(time.RFC3339) }), write: true},
	}
	for name, testCase := range cases {
		testCase := testCase
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			markerPath := filepath.Join(t.TempDir(), AuthorizationMarkerName)
			if testCase.write {
				if err := os.WriteFile(markerPath, testCase.contents, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
			if _, _, err := executor.Verify(context.Background()); err == nil {
				t.Fatalf("Verify() accepted %s", name)
			}
		})
	}
}

func markerJSON(t *testing.T, mutate func(*AuthorizationMarker)) []byte {
	t.Helper()
	marker := AuthorizationMarker{
		SchemaVersion: AuthorizationMarkerSchemaVersion,
		Operation:     OperationApply,
		Version:       "v1.2.3",
		ManifestHash:  strings.Repeat("a", 64),
		Nonce:         "nonce-123",
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Actor:         "admin",
	}
	mutate(&marker)
	contents, err := json.Marshal(marker)
	if err != nil {
		t.Fatalf("encode marker: %v", err)
	}
	return contents
}

func TestExecutorRejectsTamperedManifest(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	manifestPath := filepath.Join(stagedPath, "release.json")
	contents, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(contents), `"commit": "0123456789abcdef"`, `"commit": "tampered"`, 1)
	if tampered == string(contents) {
		t.Fatal("test did not tamper with the manifest")
	}
	if err := os.WriteFile(manifestPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a tampered manifest")
	}
}

func TestExecutorRejectsTamperedArtifact(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	artifactPath := filepath.Join(stagedPath, "bin", "nginx-guard")
	if err := os.WriteFile(artifactPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a tampered artifact")
	}
}

func TestExecutorRejectsUnexpectedStagedFile(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	if err := os.WriteFile(filepath.Join(stagedPath, "unexpected.txt"), []byte("unexpected"), 0o600); err != nil {
		t.Fatal(err)
	}

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted an unexpected staged file")
	}
}

func TestExecutorRejectsMarkerHashMismatch(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, strings.Repeat("0", 64), now)

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a marker with a mismatched manifest hash")
	}
}

func TestExecutorRejectsMarkerVersionMismatch(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, "v9.9.9", hash, now)

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a marker with a mismatched version")
	}
}

func TestExecutorRejectsOversizedMarker(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	executor, err := NewExecutor(ExecutorOptions{
		StagingDir:     stagingDir,
		MarkerPath:     markerPath,
		PublicKey:      publicKey,
		MaxMarkerBytes: 16,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted an oversized marker")
	}
}

func TestExecutorExecuteReturnsNotImplementedAfterVerification(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		operation string
		want      error
	}{
		"apply":    {operation: OperationApply, want: ErrApplyNotImplemented},
		"rollback": {operation: OperationRollback, want: ErrRollbackNotImplemented},
	}
	for name, testCase := range cases {
		testCase := testCase
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			publicKey, privateKey := testKeyPair(t)
			stagingDir, _, manifest := stageSignedBundle(t, privateKey)
			hash := manifestHashForTest(t, manifest)
			now := time.Now()
			markerPath := writeMarker(t, stagingDir, testCase.operation, manifest.Version, hash, now)
			executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
			verified, err := executor.Execute(context.Background())
			if !errors.Is(err, testCase.want) {
				t.Fatalf("Execute() error = %v, want %v", err, testCase.want)
			}
			if verified.Version != manifest.Version {
				t.Fatalf("Execute() verified version = %q, want %q", verified.Version, manifest.Version)
			}
		})
	}
}

func TestExecutorExecuteRefusesInvalidMarkerBeforeDispatch(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now.Add(-time.Hour))

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, err := executor.Execute(context.Background()); err == nil {
		t.Fatal("Execute() accepted a stale marker")
	}
}

func TestNewExecutorValidatesOptions(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	cases := map[string]ExecutorOptions{
		"relative staging dir": {StagingDir: "updates", MarkerPath: "/tmp/marker", PublicKey: publicKey},
		"relative marker":      {StagingDir: "/tmp/updates", MarkerPath: "marker", PublicKey: publicKey},
		"missing key":          {StagingDir: "/tmp/updates", MarkerPath: "/tmp/marker"},
		"negative skew":        {StagingDir: "/tmp/updates", MarkerPath: "/tmp/marker", PublicKey: publicKey, ClockSkew: -time.Second},
	}
	for name, options := range cases {
		if _, err := NewExecutor(options); err == nil {
			t.Errorf("%s: NewExecutor() accepted invalid options", name)
		}
	}
}

func TestParseAuthorizationMarkerRejectsTrailingContent(t *testing.T) {
	t.Parallel()

	contents := []byte(`{"schema_version":1,"operation":"apply","version":"v1.2.3","manifest_hash":"` + strings.Repeat("a", 64) + `","nonce":"n","issued_at":"2026-12-13T00:00:00Z","actor":"a"} {}`)
	if _, err := ParseAuthorizationMarker(contents); err == nil {
		t.Fatal("ParseAuthorizationMarker() accepted trailing content")
	}
}

// fakeServiceManager records fixed service commands for apply tests.
type fakeServiceManager struct {
	mu         sync.Mutex
	calls      []string
	failStart  map[string]error
	failStop   map[string]error
	failReload error
}

func (manager *fakeServiceManager) record(call string) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.calls = append(manager.calls, call)
}

func (manager *fakeServiceManager) Stop(_ context.Context, unit string) error {
	manager.record("stop " + unit)
	if manager.failStop != nil {
		return manager.failStop[unit]
	}
	return nil
}

func (manager *fakeServiceManager) Start(_ context.Context, unit string) error {
	manager.record("start " + unit)
	if manager.failStart != nil {
		return manager.failStart[unit]
	}
	return nil
}

func (manager *fakeServiceManager) DaemonReload(_ context.Context) error {
	manager.record("daemon-reload")
	return manager.failReload
}

func (manager *fakeServiceManager) snapshot() []string {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return append([]string(nil), manager.calls...)
}

// fakeReadiness returns a fixed sequence of readiness results.
type fakeReadiness struct {
	mu      sync.Mutex
	results []bool
	index   int
}

func (checker *fakeReadiness) Ready(_ context.Context) (bool, error) {
	checker.mu.Lock()
	defer checker.mu.Unlock()
	if len(checker.results) == 0 {
		return false, nil
	}
	if checker.index >= len(checker.results) {
		return checker.results[len(checker.results)-1], nil
	}
	result := checker.results[checker.index]
	checker.index++
	return result, nil
}

// applyLayout is a disposable versioned install layout for apply tests.
type applyLayout struct {
	binDir     string
	assetDir   string
	unitDir    string
	database   string
	backupDir  string
	resultPath string
}

// newApplyLayout creates a versioned install layout with a previous version.
func newApplyLayout(t *testing.T, previousVersion string) applyLayout {
	t.Helper()
	root := t.TempDir()
	layout := applyLayout{
		binDir:     filepath.Join(root, "bin"),
		assetDir:   filepath.Join(root, "web"),
		unitDir:    filepath.Join(root, "units"),
		database:   filepath.Join(root, "state", "guard.db"),
		backupDir:  filepath.Join(root, "backups"),
		resultPath: filepath.Join(root, "updates", ResultFileName),
	}
	for _, directory := range []string{layout.binDir, layout.assetDir, layout.unitDir, filepath.Dir(layout.database)} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if previousVersion != "" {
		binVersion := filepath.Join(layout.binDir, versionsDirName, previousVersion)
		assetVersion := filepath.Join(layout.assetDir, versionsDirName, previousVersion)
		for _, directory := range []string{binVersion, assetVersion} {
			if err := os.MkdirAll(directory, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"nginx-guard", "nginx-guardd", "nginx-guard-web"} {
			if err := os.WriteFile(filepath.Join(binVersion, name), []byte("previous "+name), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(assetVersion, "index.html"), []byte("previous index"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(versionsDirName, previousVersion), filepath.Join(layout.binDir, currentLinkName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(versionsDirName, previousVersion), filepath.Join(layout.assetDir, currentLinkName)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(layout.database, []byte("database-before-apply"), 0o600); err != nil {
		t.Fatal(err)
	}
	return layout
}

// newTestApplier builds an Applier for the layout with the supplied fakes.
func newTestApplier(t *testing.T, layout applyLayout, services ServiceManager, readiness ReadinessChecker) *Applier {
	t.Helper()
	applier, err := NewApplier(ApplyOptions{
		BinDir:           layout.binDir,
		AssetDir:         layout.assetDir,
		UnitDir:          layout.unitDir,
		DatabasePath:     layout.database,
		BackupDir:        layout.backupDir,
		ResultPath:       layout.resultPath,
		Services:         services,
		Readiness:        readiness,
		ReadinessTimeout: 50 * time.Millisecond,
		PollInterval:     time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewApplier() returned an error: %v", err)
	}
	return applier
}

// verifiedBundleFor stages a signed bundle and returns its verified form.
func verifiedBundleFor(t *testing.T) VerifiedBundle {
	t.Helper()
	_, privateKey := testKeyPair(t)
	_, stagedPath, manifest := stageSignedBundle(t, privateKey)
	return VerifiedBundle{
		Version:      manifest.Version,
		Path:         stagedPath,
		Manifest:     manifest,
		ManifestHash: manifestHashForTest(t, manifest),
		Artifacts:    manifest.Artifacts,
		MaxFileBytes: defaultLimits().MaxFileBytes,
	}
}

// currentTarget returns the version the current symlink points at.
func currentTarget(t *testing.T, directory string) string {
	t.Helper()
	target, err := os.Readlink(filepath.Join(directory, currentLinkName))
	if err != nil {
		t.Fatalf("read current link: %v", err)
	}
	return filepath.Base(target)
}

func TestExecutorExecuteRunsApplier(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)
	executor, err := NewExecutor(ExecutorOptions{
		StagingDir: stagingDir,
		MarkerPath: markerPath,
		PublicKey:  publicKey,
		Applier:    applier,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewExecutor() returned an error: %v", err)
	}
	verified, err := executor.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute() returned an error: %v", err)
	}
	if verified.Version != manifest.Version {
		t.Fatalf("Execute() verified version = %q, want %q", verified.Version, manifest.Version)
	}
	if got := currentTarget(t, layout.binDir); got != manifest.Version {
		t.Fatalf("binary current = %q, want %q", got, manifest.Version)
	}
}

func TestApplierAppliesVerifiedBundle(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{false, true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	if result.State != ApplyStateApplied {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateApplied)
	}
	if result.Version != bundle.Version {
		t.Fatalf("result version = %q, want %q", result.Version, bundle.Version)
	}
	if result.PreviousVersion != "v1.0.0" {
		t.Fatalf("result previous version = %q, want v1.0.0", result.PreviousVersion)
	}
	if got := currentTarget(t, layout.binDir); got != bundle.Version {
		t.Fatalf("binary current = %q, want %q", got, bundle.Version)
	}
	if got := currentTarget(t, layout.assetDir); got != bundle.Version {
		t.Fatalf("asset current = %q, want %q", got, bundle.Version)
	}
	installed := filepath.Join(layout.binDir, versionsDirName, bundle.Version, "nginx-guardd")
	if _, err := os.Stat(installed); err != nil {
		t.Fatalf("installed daemon binary missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(layout.unitDir, DaemonUnit)); err != nil {
		t.Fatalf("installed daemon unit missing: %v", err)
	}
	calls := services.snapshot()
	want := []string{"stop " + WebUnit, "stop " + DaemonUnit, "daemon-reload", "start " + DaemonUnit, "start " + WebUnit}
	if len(calls) != len(want) {
		t.Fatalf("service calls = %v, want %v", calls, want)
	}
	for index := range want {
		if calls[index] != want[index] {
			t.Fatalf("service call %d = %q, want %q", index, calls[index], want[index])
		}
	}
	if _, err := os.Stat(layout.resultPath); err != nil {
		t.Fatalf("result file missing: %v", err)
	}
}

// TestApplierRejectsTamperedInstalledBundle proves the post-install
// re-verification closes the TOCTOU window: a file swapped after the helper's
// initial verification is caught before the symlink flip.
func TestApplierRejectsTamperedInstalledBundle(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	applier := newTestApplier(t, layout, &fakeServiceManager{}, &fakeReadiness{results: []bool{true}})

	if err := applier.install(bundle); err != nil {
		t.Fatalf("install() returned an error: %v", err)
	}
	installed := filepath.Join(layout.binDir, versionsDirName, bundle.Version, "nginx-guardd")
	if err := os.WriteFile(installed, []byte("tampered binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := applier.verifyInstalledBundle(bundle); err == nil {
		t.Fatal("verifyInstalledBundle() accepted a tampered installed binary")
	}
}

func TestApplierRollsBackOnReadinessFailure(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{false}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a daemon that never became ready")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after rollback = %q, want v1.0.0", got)
	}
	if got := currentTarget(t, layout.assetDir); got != "v1.0.0" {
		t.Fatalf("asset current after rollback = %q, want v1.0.0", got)
	}
	calls := services.snapshot()
	if calls[len(calls)-1] != "start "+WebUnit {
		t.Fatalf("last service call = %q, want start %s", calls[len(calls)-1], WebUnit)
	}
	if _, err := os.Stat(layout.resultPath); err != nil {
		t.Fatalf("result file missing: %v", err)
	}
}

func TestApplierIsIdempotent(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, bundle.Version)
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	if result.State != ApplyStateApplied {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateApplied)
	}
	if result.Detail != "already current" {
		t.Fatalf("result detail = %q, want already current", result.Detail)
	}
	if calls := services.snapshot(); len(calls) != 0 {
		t.Fatalf("idempotent apply ran service commands: %v", calls)
	}
}

func TestApplierBacksUpDatabaseBeforeInstall(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	if _, err := applier.Apply(context.Background(), bundle); err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	entries, err := os.ReadDir(layout.backupDir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("backup entries = %d, want 1", len(entries))
	}
	backupDatabase := filepath.Join(layout.backupDir, entries[0].Name(), filepath.Base(layout.database))
	contents, err := os.ReadFile(backupDatabase)
	if err != nil {
		t.Fatalf("read backup database: %v", err)
	}
	if string(contents) != "database-before-apply" {
		t.Fatalf("backup database = %q, want the pre-apply contents", contents)
	}
}

// addInstalledVersion creates a versioned install directory with the required
// binaries and WebUI assets.
func addInstalledVersion(t *testing.T, layout applyLayout, version string) {
	t.Helper()
	binVersion := filepath.Join(layout.binDir, versionsDirName, version)
	assetVersion := filepath.Join(layout.assetDir, versionsDirName, version)
	for _, directory := range []string{binVersion, assetVersion} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"nginx-guard", "nginx-guardd", "nginx-guard-web"} {
		if err := os.WriteFile(filepath.Join(binVersion, name), []byte(version+" "+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(assetVersion, "index.html"), []byte(version+" index"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// setCurrentVersion points the current symlinks at the given version.
func setCurrentVersion(t *testing.T, layout applyLayout, version string) {
	t.Helper()
	for _, directory := range []string{layout.binDir, layout.assetDir} {
		linkPath := filepath.Join(directory, currentLinkName)
		if err := os.Remove(linkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(versionsDirName, version), linkPath); err != nil {
			t.Fatal(err)
		}
	}
}

// addStagedVersion creates a fake staged version directory under the staging root.
func addStagedVersion(t *testing.T, layout applyLayout, version string) {
	t.Helper()
	directory := filepath.Join(filepath.Dir(layout.resultPath), versionsDirName, version)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "staged.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// versionNames returns the sorted version directory names under a root.
func versionNames(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, versionsDirName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func TestApplierRollbackRestoresPreviousVersion(t *testing.T) {
	t.Parallel()

	layout := newApplyLayout(t, "v1.0.0")
	addInstalledVersion(t, layout, "v1.2.3")
	setCurrentVersion(t, layout, "v1.2.3")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Rollback(context.Background(), VerifiedBundle{Version: "v1.2.3"})
	if err != nil {
		t.Fatalf("Rollback() returned an error: %v", err)
	}
	if result.State != ApplyStateRolledBack {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateRolledBack)
	}
	if result.Version != "v1.0.0" {
		t.Fatalf("result version = %q, want v1.0.0", result.Version)
	}
	if result.PreviousVersion != "v1.2.3" {
		t.Fatalf("result previous version = %q, want v1.2.3", result.PreviousVersion)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current = %q, want v1.0.0", got)
	}
	if got := currentTarget(t, layout.assetDir); got != "v1.0.0" {
		t.Fatalf("asset current = %q, want v1.0.0", got)
	}
	calls := services.snapshot()
	want := []string{"stop " + WebUnit, "stop " + DaemonUnit, "start " + DaemonUnit, "start " + WebUnit}
	if len(calls) != len(want) {
		t.Fatalf("service calls = %v, want %v", calls, want)
	}
	for index := range want {
		if calls[index] != want[index] {
			t.Fatalf("service call %d = %q, want %q", index, calls[index], want[index])
		}
	}
	if _, err := os.Stat(layout.resultPath); err != nil {
		t.Fatalf("result file missing: %v", err)
	}
}

func TestApplierRollbackRequiresPreviousVersion(t *testing.T) {
	t.Parallel()

	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	if _, err := applier.Rollback(context.Background(), VerifiedBundle{Version: "v1.0.0"}); !errors.Is(err, ErrNoPreviousVersion) {
		t.Fatalf("Rollback() error = %v, want ErrNoPreviousVersion", err)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current = %q, want v1.0.0", got)
	}
	if calls := services.snapshot(); len(calls) != 0 {
		t.Fatalf("rollback without a previous version ran service commands: %v", calls)
	}
}

func TestApplierRollbackRestoresOnReadinessFailure(t *testing.T) {
	t.Parallel()

	layout := newApplyLayout(t, "v1.0.0")
	addInstalledVersion(t, layout, "v1.2.3")
	setCurrentVersion(t, layout, "v1.2.3")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{false}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Rollback(context.Background(), VerifiedBundle{Version: "v1.2.3"})
	if err == nil {
		t.Fatal("Rollback() accepted a daemon that never became ready")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.2.3" {
		t.Fatalf("binary current after failed rollback = %q, want v1.2.3", got)
	}
	if got := currentTarget(t, layout.assetDir); got != "v1.2.3" {
		t.Fatalf("asset current after failed rollback = %q, want v1.2.3", got)
	}
	if _, err := os.Stat(layout.resultPath); err != nil {
		t.Fatalf("result file missing: %v", err)
	}
}

func TestApplierPrunesOldVersions(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	addInstalledVersion(t, layout, "v0.9.0")
	addInstalledVersion(t, layout, "v1.1.0")
	for _, version := range []string{"v0.9.0", "v1.0.0", "v1.1.0", bundle.Version} {
		addStagedVersion(t, layout, version)
	}
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	if _, err := applier.Apply(context.Background(), bundle); err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	want := []string{"v1.0.0", bundle.Version}
	for _, root := range []string{layout.binDir, layout.assetDir, filepath.Dir(layout.resultPath)} {
		got := versionNames(t, root)
		if len(got) != len(want) {
			t.Fatalf("retained versions under %q = %v, want %v", root, got, want)
		}
		for index := range want {
			if got[index] != want[index] {
				t.Fatalf("retained versions under %q = %v, want %v", root, got, want)
			}
		}
	}
}

func TestExecutorExecuteRunsRollback(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationRollback, manifest.Version, hash, now)
	layout := newApplyLayout(t, "v1.0.0")
	addInstalledVersion(t, layout, manifest.Version)
	setCurrentVersion(t, layout, manifest.Version)
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)
	executor, err := NewExecutor(ExecutorOptions{
		StagingDir: stagingDir,
		MarkerPath: markerPath,
		PublicKey:  publicKey,
		Applier:    applier,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewExecutor() returned an error: %v", err)
	}
	verified, err := executor.Execute(context.Background())
	if err != nil {
		t.Fatalf("Execute() returned an error: %v", err)
	}
	if verified.Version != manifest.Version {
		t.Fatalf("Execute() verified version = %q, want %q", verified.Version, manifest.Version)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after rollback = %q, want v1.0.0", got)
	}
}

func TestNewApplierValidatesOptions(t *testing.T) {
	t.Parallel()

	services := &fakeServiceManager{}
	readiness := &fakeReadiness{}
	valid := ApplyOptions{
		BinDir:       "/usr/libexec/nginx-guard",
		AssetDir:     "/usr/share/nginx-guard/web",
		UnitDir:      "/etc/systemd/system",
		DatabasePath: "/var/lib/nginx-guard/guard.db",
		BackupDir:    "/var/backups/nginx-guard",
		ResultPath:   "/var/lib/nginx-guard/updates/result.json",
		Services:     services,
		Readiness:    readiness,
	}
	if _, err := NewApplier(valid); err != nil {
		t.Fatalf("NewApplier() rejected valid options: %v", err)
	}
	cases := map[string]func(*ApplyOptions){
		"relative bin dir":   func(options *ApplyOptions) { options.BinDir = "bin" },
		"relative asset dir": func(options *ApplyOptions) { options.AssetDir = "web" },
		"relative unit dir":  func(options *ApplyOptions) { options.UnitDir = "units" },
		"relative database":  func(options *ApplyOptions) { options.DatabasePath = "guard.db" },
		"relative backup":    func(options *ApplyOptions) { options.BackupDir = "backups" },
		"relative result":    func(options *ApplyOptions) { options.ResultPath = "result.json" },
		"missing services":   func(options *ApplyOptions) { options.Services = nil },
		"missing readiness":  func(options *ApplyOptions) { options.Readiness = nil },
	}
	for name, mutate := range cases {
		options := valid
		mutate(&options)
		if _, err := NewApplier(options); err == nil {
			t.Errorf("%s: NewApplier() accepted invalid options", name)
		}
	}
}

// TestApplierAbortsBeforeSwapWhenBackupFails covers the migration preflight
// safety: the database backup runs before the version swap, so a backup
// failure must leave the previous version installed and the services running.
func TestApplierAbortsBeforeSwapWhenBackupFails(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	// Make the backup root a regular file so the backup directory cannot be created.
	if err := os.WriteFile(layout.backupDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a failed database backup")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after failed backup = %q, want v1.0.0", got)
	}
	if got := currentTarget(t, layout.assetDir); got != "v1.0.0" {
		t.Fatalf("asset current after failed backup = %q, want v1.0.0", got)
	}
	// The failed apply must restart the services it stopped.
	calls := services.snapshot()
	if len(calls) == 0 || calls[len(calls)-1] != "start "+WebUnit {
		t.Fatalf("services were not restarted after a failed backup: %v", calls)
	}
}

// TestApplierRestoresOnInstallFailure verifies that a bundle that cannot be
// installed restores the previous version instead of leaving a partial swap.
func TestApplierRestoresOnInstallFailure(t *testing.T) {
	t.Parallel()

	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	// A staged path without a bin/ directory fails during install.
	brokenPath := t.TempDir()
	if err := os.MkdirAll(filepath.Join(brokenPath, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := VerifiedBundle{Version: "v1.2.3", Path: brokenPath}

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a bundle without binaries")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after failed install = %q, want v1.0.0", got)
	}
}

// TestApplierRestoresOnDaemonReloadFailure verifies that a systemd reload
// failure restores the previous version.
func TestApplierRestoresOnDaemonReloadFailure(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{failReload: errors.New("daemon-reload failed")}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a failed systemd reload")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after failed reload = %q, want v1.0.0", got)
	}
}

// TestApplierRestoresOnDaemonStartFailure verifies that a daemon start failure
// restores the previous version.
func TestApplierRestoresOnDaemonStartFailure(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{failStart: map[string]error{DaemonUnit: errors.New("start failed")}}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a failed daemon start")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after failed daemon start = %q, want v1.0.0", got)
	}
}

// TestApplierRestoresOnWebStartFailure verifies that a WebUI start failure
// restores the previous version.
func TestApplierRestoresOnWebStartFailure(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	services := &fakeServiceManager{failStart: map[string]error{WebUnit: errors.New("start failed")}}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err == nil {
		t.Fatal("Apply() accepted a failed WebUI start")
	}
	if result.State != ApplyStateFailed {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateFailed)
	}
	if got := currentTarget(t, layout.binDir); got != "v1.0.0" {
		t.Fatalf("binary current after failed WebUI start = %q, want v1.0.0", got)
	}
}

// TestApplierAppliesFlatLayout verifies that a non-versioned install layout is
// snapshotted and upgraded to the versioned layout.
func TestApplierAppliesFlatLayout(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "")
	// Populate the flat layout with the current binaries and assets.
	for _, name := range []string{"nginx-guard", "nginx-guardd", "nginx-guard-web"} {
		if err := os.WriteFile(filepath.Join(layout.binDir, name), []byte("flat "+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(layout.assetDir, "index.html"), []byte("flat index"), 0o644); err != nil {
		t.Fatal(err)
	}
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	result, err := applier.Apply(context.Background(), bundle)
	if err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	if result.State != ApplyStateApplied {
		t.Fatalf("result state = %q, want %q", result.State, ApplyStateApplied)
	}
	if result.PreviousVersion != "" {
		t.Fatalf("result previous version = %q, want empty", result.PreviousVersion)
	}
	if got := currentTarget(t, layout.binDir); got != bundle.Version {
		t.Fatalf("binary current = %q, want %q", got, bundle.Version)
	}
	// The flat layout must be snapshotted before the upgrade.
	entries, err := os.ReadDir(layout.backupDir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("backup entries = %d, want 1", len(entries))
	}
	backupBin := filepath.Join(layout.backupDir, entries[0].Name(), "bin", "nginx-guardd")
	if _, err := os.Stat(backupBin); err != nil {
		t.Fatalf("flat binary backup missing: %v", err)
	}
}

// TestApplierBackupIncludesDatabaseSidecars verifies that the SQLite WAL and
// shared-memory sidecars are backed up with the database.
func TestApplierBackupIncludesDatabaseSidecars(t *testing.T) {
	t.Parallel()

	bundle := verifiedBundleFor(t)
	layout := newApplyLayout(t, "v1.0.0")
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(layout.database+suffix, []byte("sidecar"+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	services := &fakeServiceManager{}
	readiness := &fakeReadiness{results: []bool{true}}
	applier := newTestApplier(t, layout, services, readiness)

	if _, err := applier.Apply(context.Background(), bundle); err != nil {
		t.Fatalf("Apply() returned an error: %v", err)
	}
	entries, err := os.ReadDir(layout.backupDir)
	if err != nil {
		t.Fatalf("read backup directory: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("backup entries = %d, want 1", len(entries))
	}
	backupDir := filepath.Join(layout.backupDir, entries[0].Name())
	base := filepath.Base(layout.database)
	for _, name := range []string{base, base + "-wal", base + "-shm"} {
		if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
			t.Fatalf("backup missing %q: %v", name, err)
		}
	}
}

// TestExecutorRejectsDetachedSignatureMismatch verifies that a staged bundle
// whose release.json.sig disagrees with release.json is refused.
func TestExecutorRejectsDetachedSignatureMismatch(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	sigPath := filepath.Join(stagedPath, "release.json.sig")
	if err := os.WriteFile(sigPath, []byte("different-signature\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a mismatched detached signature")
	}
}

// TestExecutorRejectsSymlinkedStagedDirectory verifies that a staged version
// directory that is a symlink is refused.
func TestExecutorRejectsSymlinkedStagedDirectory(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	stagingDir, stagedPath, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()
	markerPath := writeMarker(t, stagingDir, OperationApply, manifest.Version, hash, now)

	realPath := stagedPath + ".real"
	if err := os.Rename(stagedPath, realPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, stagedPath); err != nil {
		t.Fatal(err)
	}

	executor := newTestExecutor(t, stagingDir, markerPath, publicKey, now)
	if _, _, err := executor.Verify(context.Background()); err == nil {
		t.Fatal("Verify() accepted a symlinked staged directory")
	}
}

// TestAuthorizationMarkerVerifyFreshness covers the marker freshness window.
func TestAuthorizationMarkerVerifyFreshness(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	marker := func(issuedAt time.Time) AuthorizationMarker {
		return AuthorizationMarker{IssuedAt: issuedAt.UTC().Format(time.RFC3339)}
	}
	cases := []struct {
		name      string
		marker    AuthorizationMarker
		maxAge    time.Duration
		clockSkew time.Duration
		wantErr   bool
	}{
		{name: "fresh", marker: marker(now.Add(-time.Minute)), maxAge: 15 * time.Minute, clockSkew: time.Minute},
		{name: "stale", marker: marker(now.Add(-time.Hour)), maxAge: 15 * time.Minute, clockSkew: time.Minute, wantErr: true},
		{name: "future", marker: marker(now.Add(time.Hour)), maxAge: 15 * time.Minute, clockSkew: time.Minute, wantErr: true},
		{name: "within skew", marker: marker(now.Add(30 * time.Second)), maxAge: 15 * time.Minute, clockSkew: time.Minute},
		{name: "zero max age", marker: marker(now), maxAge: 0, clockSkew: time.Minute, wantErr: true},
		{name: "negative skew", marker: marker(now), maxAge: 15 * time.Minute, clockSkew: -time.Second, wantErr: true},
		{name: "bad timestamp", marker: AuthorizationMarker{IssuedAt: "yesterday"}, maxAge: 15 * time.Minute, clockSkew: time.Minute, wantErr: true},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			err := testCase.marker.VerifyFreshness(now, testCase.maxAge, testCase.clockSkew)
			if testCase.wantErr && err == nil {
				t.Fatalf("VerifyFreshness() accepted %s", testCase.name)
			}
			if !testCase.wantErr && err != nil {
				t.Fatalf("VerifyFreshness() rejected %s: %v", testCase.name, err)
			}
		})
	}
}
