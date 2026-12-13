package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/update"
)

func writePublicKey(t *testing.T) string {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "update-public-key")
	encoded := base64.StdEncoding.EncodeToString(publicKey)
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeMarkerFile(t *testing.T, stagingDir string, marker update.AuthorizationMarker) string {
	t.Helper()
	contents, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stagingDir, update.AuthorizationMarkerName)
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunRejectsMissingFlags(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run(nil, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted missing flags")
	}
}

func TestRunRejectsRelativePaths(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"--staging-dir", "updates", "--marker", "/tmp/marker"}, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted a relative staging directory")
	}
	if err := run([]string{"--staging-dir", "/tmp/updates", "--marker", "marker"}, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted a relative marker path")
	}
}

func TestRunRejectsUnexpectedArguments(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"--staging-dir", "/tmp/updates", "--marker", "/tmp/marker", "extra"}, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted a positional argument")
	}
}

func TestRunRejectsMissingPublicKey(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing-key")
	if err := run([]string{"--staging-dir", "/tmp/updates", "--marker", "/tmp/marker"}, &stdout, &stderr, missing); err == nil {
		t.Fatal("run() accepted a missing public key")
	}
}

func TestRunRejectsInvalidMarker(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	markerPath := filepath.Join(stagingDir, update.AuthorizationMarkerName)
	if err := os.WriteFile(markerPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--staging-dir", stagingDir, "--marker", markerPath}, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted an invalid marker")
	}
}

func TestRunRejectsMissingStagedBundle(t *testing.T) {
	t.Parallel()

	stagingDir := t.TempDir()
	markerPath := writeMarkerFile(t, stagingDir, update.AuthorizationMarker{
		SchemaVersion: update.AuthorizationMarkerSchemaVersion,
		Operation:     update.OperationApply,
		Version:       "v1.2.3",
		ManifestHash:  strings.Repeat("a", 64),
		Nonce:         "nonce-123",
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Actor:         "admin",
	})
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--staging-dir", stagingDir, "--marker", markerPath}, &stdout, &stderr, writePublicKey(t)); err == nil {
		t.Fatal("run() accepted a marker without a staged bundle")
	}
}
