package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/update"
)

func writeBundle(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	for _, name := range update.RequiredBundleEntries {
		target := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("content of "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func writeKeyFile(t *testing.T, privateKey ed25519.PrivateKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signing-key")
	encoded := base64.StdEncoding.EncodeToString(privateKey)
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signBundle(t *testing.T, directory, keyFile string) {
	t.Helper()
	if err := runSign([]string{
		"--dir", directory,
		"--version", "v1.2.3",
		"--commit", "0123456789abcdef",
		"--build-date", "2026-12-13T00:00:00Z",
		"--key-file", keyFile,
	}); err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
}

func TestSignAndVerifyBundle(t *testing.T) {
	t.Parallel()

	directory := writeBundle(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBundle(t, directory, writeKeyFile(t, privateKey))

	if err := runVerify([]string{
		"--dir", directory,
		"--public-key", base64.StdEncoding.EncodeToString(publicKey),
		"--require-signature",
	}); err != nil {
		t.Fatalf("verify bundle: %v", err)
	}
}

func TestVerifyRejectsTamperedArtifact(t *testing.T) {
	t.Parallel()

	directory := writeBundle(t)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBundle(t, directory, writeKeyFile(t, privateKey))

	target := filepath.Join(directory, "bin", "nginx-guard")
	if err := os.WriteFile(target, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{"--dir", directory, "--key-file", writeKeyFile(t, privateKey)}); err == nil {
		t.Fatal("verify accepted a tampered artifact")
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	t.Parallel()

	directory := writeBundle(t)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBundle(t, directory, writeKeyFile(t, privateKey))

	signaturePath := filepath.Join(directory, defaultSignatureName)
	if err := os.WriteFile(signaturePath, []byte("AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{"--dir", directory, "--key-file", writeKeyFile(t, privateKey)}); err == nil {
		t.Fatal("verify accepted a tampered signature")
	}
}

func TestVerifyRequiresSignatureWhenRequested(t *testing.T) {
	t.Parallel()

	directory := writeBundle(t)
	if err := runSign([]string{"--dir", directory, "--version", "v1.2.3", "--key-file", ""}); err != nil {
		t.Fatalf("sign unsigned bundle: %v", err)
	}
	if err := runVerify([]string{"--dir", directory, "--require-signature"}); err == nil {
		t.Fatal("verify accepted an unsigned manifest when a signature was required")
	}
	if err := runVerify([]string{"--dir", directory}); err != nil {
		t.Fatalf("verify rejected an unsigned manifest without a signature requirement: %v", err)
	}
}

func TestVerifyRejectsMismatchedSignatures(t *testing.T) {
	t.Parallel()

	directory := writeBundle(t)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBundle(t, directory, writeKeyFile(t, privateKey))

	manifestPath := filepath.Join(directory, defaultManifestName)
	contents, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := update.ParseManifest(contents)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := writeManifest(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{"--dir", directory, "--key-file", writeKeyFile(t, privateKey)}); err == nil {
		t.Fatal("verify accepted mismatched manifest and detached signatures")
	}
}
