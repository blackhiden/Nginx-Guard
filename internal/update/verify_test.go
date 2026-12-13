package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func artifactFor(name string, contents []byte) Artifact {
	sum := sha256.Sum256(contents)
	return Artifact{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(contents))}
}

func TestVerifyManifestAcceptsSignedManifest(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if err := VerifyManifest(signed, publicKey); err != nil {
		t.Fatalf("VerifyManifest() rejected a signed manifest: %v", err)
	}
}

func TestVerifyManifestRejectsTamperedManifest(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	signed.Version = "v9.9.9"
	if err := VerifyManifest(signed, publicKey); err == nil {
		t.Fatal("VerifyManifest() accepted a tampered manifest")
	}
}

func TestVerifyManifestRejectsWrongKey(t *testing.T) {
	t.Parallel()

	_, privateKey := testKeyPair(t)
	otherPublicKey, _ := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if err := VerifyManifest(signed, otherPublicKey); err == nil {
		t.Fatal("VerifyManifest() accepted a manifest signed by another key")
	}
}

func TestVerifyArtifactAcceptsMatchingBytes(t *testing.T) {
	t.Parallel()

	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	if err := VerifyArtifact(bytes.NewReader(contents), artifact, 1<<20); err != nil {
		t.Fatalf("VerifyArtifact() rejected matching bytes: %v", err)
	}
}

func TestVerifyArtifactRejectsTamperedBytes(t *testing.T) {
	t.Parallel()

	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	tampered := []byte("nginx-guard binari")
	if err := VerifyArtifact(bytes.NewReader(tampered), artifact, 1<<20); err == nil {
		t.Fatal("VerifyArtifact() accepted tampered bytes")
	}
}

func TestVerifyArtifactRejectsTruncatedStream(t *testing.T) {
	t.Parallel()

	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	if err := VerifyArtifact(bytes.NewReader(contents[:4]), artifact, 1<<20); err == nil {
		t.Fatal("VerifyArtifact() accepted a truncated stream")
	}
}

func TestVerifyArtifactRejectsOversizedArtifact(t *testing.T) {
	t.Parallel()

	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	artifact.Size = int64(len(contents) - 1)
	if err := VerifyArtifact(bytes.NewReader(contents), artifact, 1<<20); err == nil {
		t.Fatal("VerifyArtifact() accepted an oversized artifact")
	}
	if err := VerifyArtifact(bytes.NewReader(contents), artifact, 4); err == nil {
		t.Fatal("VerifyArtifact() accepted an artifact above the size bound")
	}
}

func TestVerifyArtifactFileRejectsSymlink(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	contents := []byte("nginx-guard binary")
	if err := os.WriteFile(target, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	artifact := artifactFor("bin/nginx-guard", contents)
	if err := VerifyArtifactFile(link, artifact, 1<<20); err == nil {
		t.Fatal("VerifyArtifactFile() accepted a symlink")
	}
}

func TestVerifyBundleAcceptsMatchingFiles(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	path := filepath.Join(directory, "bin", "nginx-guard")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := testManifest()
	manifest.Artifacts = []Artifact{artifact}
	if err := VerifyBundle(manifest, directory, 1<<20); err != nil {
		t.Fatalf("VerifyBundle() rejected matching files: %v", err)
	}
}

func TestVerifyBundleRejectsTamperedFile(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	contents := []byte("nginx-guard binary")
	artifact := artifactFor("bin/nginx-guard", contents)
	path := filepath.Join(directory, "bin", "nginx-guard")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := testManifest()
	manifest.Artifacts = []Artifact{artifact}
	if err := VerifyBundle(manifest, directory, 1<<20); err == nil {
		t.Fatal("VerifyBundle() accepted a tampered file")
	}
}

// errorReader fails every read so VerifyArtifact must surface the read error.
type errorReader struct{}

func (errorReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

func TestVerifyArtifactRejectsReadError(t *testing.T) {
	t.Parallel()

	artifact := Artifact{Name: "bin/nginx-guard", SHA256: strings.Repeat("a", 64), Size: 16}
	if err := VerifyArtifact(errorReader{}, artifact, 1<<20); err == nil {
		t.Fatal("VerifyArtifact() accepted a failing reader")
	}
}
