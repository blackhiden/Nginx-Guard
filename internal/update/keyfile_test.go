package update

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestReadPublicKeyFileAcceptsSecureFile(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	path := filepath.Join(t.TempDir(), "update-public-key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(publicKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, err := ReadPublicKeyFile(path)
	if err != nil {
		t.Fatalf("ReadPublicKeyFile() returned an error: %v", err)
	}
	if !bytes.Equal(parsed, publicKey) {
		t.Fatal("ReadPublicKeyFile() returned a different key")
	}
}

func TestReadPublicKeyFileRejectsWritableFile(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	path := filepath.Join(t.TempDir(), "update-public-key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(publicKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(path); err == nil {
		t.Fatal("ReadPublicKeyFile() accepted a world-writable key file")
	}
}

func TestReadPublicKeyFileRejectsSymlink(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "real-key")
	if err := os.WriteFile(target, []byte(base64.StdEncoding.EncodeToString(publicKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "update-public-key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPublicKeyFile(link); err == nil {
		t.Fatal("ReadPublicKeyFile() accepted a symlinked key file")
	}
}

func TestReadPublicKeyFileRejectsDirectory(t *testing.T) {
	t.Parallel()

	if _, err := ReadPublicKeyFile(t.TempDir()); err == nil {
		t.Fatal("ReadPublicKeyFile() accepted a directory")
	}
}
