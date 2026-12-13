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

	publicKey, privateKey := testKeyPair(t)
	stagingDir, _, manifest := stageSignedBundle(t, privateKey)
	hash := manifestHashForTest(t, manifest)
	now := time.Now()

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
