package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func validBundleEntries() map[string][]byte {
	entries := make(map[string][]byte)
	for _, name := range RequiredBundleEntries {
		entries[name] = []byte("content of " + name)
	}
	return entries
}

func buildBundle(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	return buildBundleWithHeader(t, entries, nil)
}

func buildBundleWithHeader(t *testing.T, entries map[string][]byte, extra *tar.Header) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for name, contents := range entries {
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(contents)), Typeflag: tar.TypeReg}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(contents); err != nil {
			t.Fatal(err)
		}
	}
	if extra != nil {
		if err := tarWriter.WriteHeader(extra); err != nil {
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

func defaultLimits() BundleLimits {
	return BundleLimits{MaxBundleBytes: 1 << 20, MaxFileBytes: 1 << 16}
}

func TestValidateBundleArchiveAcceptsValidBundle(t *testing.T) {
	t.Parallel()

	bundle := buildBundle(t, validBundleEntries())
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err != nil {
		t.Fatalf("ValidateBundleArchive() rejected a valid bundle: %v", err)
	}
}

func TestValidateBundleArchiveRejectsTraversal(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	entries["../evil"] = []byte("evil")
	bundle := buildBundle(t, entries)
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a traversal entry")
	}
}

func TestValidateBundleArchiveRejectsSymlink(t *testing.T) {
	t.Parallel()

	bundle := buildBundleWithHeader(t, validBundleEntries(), &tar.Header{Name: "bin/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a symlink")
	}
}

func TestValidateBundleArchiveRejectsHardlink(t *testing.T) {
	t.Parallel()

	bundle := buildBundleWithHeader(t, validBundleEntries(), &tar.Header{Name: "bin/link", Typeflag: tar.TypeLink, Linkname: "bin/nginx-guard"})
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a hardlink")
	}
}

func TestValidateBundleArchiveRejectsDevice(t *testing.T) {
	t.Parallel()

	bundle := buildBundleWithHeader(t, validBundleEntries(), &tar.Header{Name: "bin/device", Typeflag: tar.TypeChar})
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a device entry")
	}
}

func TestValidateBundleArchiveRejectsUnexpectedEntry(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	entries["unexpected.txt"] = []byte("unexpected")
	bundle := buildBundle(t, entries)
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted an unexpected entry")
	}
}

func TestValidateBundleArchiveRejectsOversizedFile(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	entries["web/large.js"] = bytes.Repeat([]byte("a"), 1<<17)
	bundle := buildBundle(t, entries)
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted an oversized file")
	}
}

func TestValidateBundleArchiveRejectsMissingRequiredEntry(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	delete(entries, "bin/nginx-guardd")
	bundle := buildBundle(t, entries)
	if err := ValidateBundleArchive(bytes.NewReader(bundle), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a bundle missing a required entry")
	}
}

func writeBundleDirectory(t *testing.T, entries map[string][]byte) string {
	t.Helper()
	directory := t.TempDir()
	for name, contents := range entries {
		target := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func TestValidateBundleDirectoryAcceptsValidBundle(t *testing.T) {
	t.Parallel()

	directory := writeBundleDirectory(t, validBundleEntries())
	if err := ValidateBundleDirectory(directory, defaultLimits()); err != nil {
		t.Fatalf("ValidateBundleDirectory() rejected a valid bundle: %v", err)
	}
}

func TestValidateBundleDirectoryRejectsSymlink(t *testing.T) {
	t.Parallel()

	directory := writeBundleDirectory(t, validBundleEntries())
	if err := os.Symlink("/etc/passwd", filepath.Join(directory, "bin", "link")); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBundleDirectory(directory, defaultLimits()); err == nil {
		t.Fatal("ValidateBundleDirectory() accepted a symlink")
	}
}

func TestValidateBundleDirectoryRejectsMissingRequiredEntry(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	delete(entries, "web/index.html")
	directory := writeBundleDirectory(t, entries)
	if err := ValidateBundleDirectory(directory, defaultLimits()); err == nil {
		t.Fatal("ValidateBundleDirectory() accepted a bundle missing a required entry")
	}
}

func TestCheckDiskSpace(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	if err := CheckDiskSpace(directory, 1); err != nil {
		t.Fatalf("CheckDiskSpace() rejected a small requirement: %v", err)
	}
	if err := CheckDiskSpace(directory, 1<<62); err == nil {
		t.Fatal("CheckDiskSpace() accepted an impossible requirement")
	}
}

func TestValidateBundleArchiveRejectsInvalidGzip(t *testing.T) {
	t.Parallel()

	if err := ValidateBundleArchive(bytes.NewReader([]byte("not a gzip archive")), defaultLimits()); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a non-gzip archive")
	}
}

func TestValidateBundleArchiveRejectsTotalSizeBound(t *testing.T) {
	t.Parallel()

	bundle := buildBundle(t, validBundleEntries())
	limits := BundleLimits{MaxBundleBytes: 32, MaxFileBytes: 1 << 16}
	if err := ValidateBundleArchive(bytes.NewReader(bundle), limits); err == nil {
		t.Fatal("ValidateBundleArchive() accepted a bundle above the total size bound")
	}
}
