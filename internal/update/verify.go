package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// VerifyManifest validates the manifest fields and its detached Ed25519 signature.
func VerifyManifest(manifest Manifest, publicKey ed25519.PublicKey) error {
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("validate manifest: %w", err)
	}
	if err := manifest.VerifySignature(publicKey); err != nil {
		return err
	}
	return nil
}

// VerifyArtifact streams an artifact and verifies its SHA-256 and size.
// The reader is bounded to expected.Size+1 bytes so an oversized artifact is
// detected without reading an unbounded stream.
func VerifyArtifact(reader io.Reader, expected Artifact, maxBytes int64) error {
	if maxBytes <= 0 {
		return errors.New("artifact size bound must be positive")
	}
	if expected.Size <= 0 || expected.Size > maxBytes {
		return fmt.Errorf("artifact %q size %d is outside the bound", expected.Name, expected.Size)
	}
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(reader, expected.Size+1))
	if err != nil {
		return fmt.Errorf("read artifact %q: %w", expected.Name, err)
	}
	if written != expected.Size {
		return fmt.Errorf("artifact %q size mismatch: got %d, want %d", expected.Name, written, expected.Size)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expected.SHA256 {
		return fmt.Errorf("artifact %q checksum mismatch", expected.Name)
	}
	return nil
}

// VerifyArtifactFile opens a regular file and verifies it against the expected artifact.
func VerifyArtifactFile(path string, expected Artifact, maxBytes int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect artifact %q: %w", expected.Name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("artifact %q is not a regular file", expected.Name)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open artifact %q: %w", expected.Name, err)
	}
	defer file.Close()
	return VerifyArtifact(file, expected, maxBytes)
}

// VerifyBundle verifies every artifact in the manifest against the bundle directory.
func VerifyBundle(manifest Manifest, bundleDir string, maxBytes int64) error {
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("validate manifest: %w", err)
	}
	root := filepath.Clean(bundleDir)
	for _, artifact := range manifest.Artifacts {
		resolved := filepath.Join(root, filepath.FromSlash(artifact.Name))
		if resolved != root && !strings.HasPrefix(resolved, root+string(os.PathSeparator)) {
			return fmt.Errorf("artifact %q escapes the bundle directory", artifact.Name)
		}
		if err := VerifyArtifactFile(resolved, artifact, maxBytes); err != nil {
			return err
		}
	}
	return nil
}
