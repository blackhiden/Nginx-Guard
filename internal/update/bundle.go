package update

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// RequiredBundleEntries lists the files every release bundle must contain.
var RequiredBundleEntries = []string{
	"bin/nginx-guard",
	"bin/nginx-guardd",
	"bin/nginx-guard-web",
	"web/index.html",
	"nginx-guardd.service",
	"nginx-guard-web.service",
	"nginx-guard.tmpfiles",
	"configs/config.example.yaml",
	"configs/policies.d/web-abuse-default.example.yaml",
}

var allowedBundlePrefixes = []string{"bin/", "web/", "configs/", "nginx/", "prometheus/"}

var allowedBundleFiles = map[string]struct{}{
	"nginx-guardd.service":    {},
	"nginx-guard-web.service": {},
	"nginx-guard.tmpfiles":    {},
	"install-debian.sh":       {},
	"BUILD-METADATA":          {},
	"release.json":            {},
	"release.json.sig":        {},
}

// BundleLimits bounds a bundle's total and per-file size.
type BundleLimits struct {
	MaxBundleBytes int64
	MaxFileBytes   int64
}

// ValidateBundleArchive validates a gzipped tar bundle without extracting it.
func ValidateBundleArchive(reader io.Reader, limits BundleLimits) error {
	if limits.MaxBundleBytes <= 0 || limits.MaxFileBytes <= 0 {
		return errors.New("bundle limits must be positive")
	}
	gzipReader, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("open bundle archive: %w", err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)
	seen := make(map[string]struct{})
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read bundle archive: %w", err)
		}
		name := path.Clean(header.Name)
		if err := validateBundleEntry(name, header, limits); err != nil {
			return err
		}
		if header.Typeflag == tar.TypeReg {
			total += header.Size
			if total > limits.MaxBundleBytes {
				return errors.New("bundle exceeds the total size bound")
			}
			seen[name] = struct{}{}
		}
	}
	for _, required := range RequiredBundleEntries {
		if _, ok := seen[required]; !ok {
			return fmt.Errorf("bundle is missing required entry %q", required)
		}
	}
	return nil
}

func validateBundleEntry(name string, header *tar.Header, limits BundleLimits) error {
	raw := header.Name
	if raw == "" || raw == "." {
		return nil
	}
	if path.IsAbs(raw) {
		return fmt.Errorf("bundle entry %q is an absolute path", header.Name)
	}
	for _, segment := range strings.Split(raw, "/") {
		if segment == ".." {
			return fmt.Errorf("bundle entry %q contains a parent reference", header.Name)
		}
	}
	switch header.Typeflag {
	case tar.TypeDir:
		return nil
	case tar.TypeReg:
	case tar.TypeSymlink, tar.TypeLink:
		return fmt.Errorf("bundle entry %q is a link", header.Name)
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return fmt.Errorf("bundle entry %q is a device or fifo", header.Name)
	default:
		return fmt.Errorf("bundle entry %q has an unsupported type", header.Name)
	}
	if header.Size > limits.MaxFileBytes {
		return fmt.Errorf("bundle entry %q exceeds the per-file size bound", header.Name)
	}
	if !allowedBundleEntry(name) {
		return fmt.Errorf("bundle entry %q is not expected", header.Name)
	}
	return nil
}

func allowedBundleEntry(name string) bool {
	if _, ok := allowedBundleFiles[name]; ok {
		return true
	}
	for _, prefix := range allowedBundlePrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ValidateBundleDirectory validates an extracted bundle directory.
func ValidateBundleDirectory(directory string, limits BundleLimits) error {
	return validateBundleDirectory(directory, limits, nil)
}

// ValidateStagedBundleDirectory validates a staged bundle directory.
//
// A staged directory contains the release bundle plus the staged.json marker
// written by the Stager. It accepts that marker in addition to the release
// bundle entries and rejects every other unexpected file.
func ValidateStagedBundleDirectory(directory string, limits BundleLimits) error {
	return validateBundleDirectory(directory, limits, map[string]struct{}{StagedMarkerName: {}})
}

// ValidateSourceStagedBundleDirectory validates a staged source-built bundle
// directory. It accepts the staged.json marker and the source-build.json
// manifest in addition to the release bundle entries and rejects every other
// unexpected file.
func ValidateSourceStagedBundleDirectory(directory string, limits BundleLimits) error {
	return validateBundleDirectory(directory, limits, map[string]struct{}{
		StagedMarkerName:        {},
		SourceBuildManifestName: {},
	})
}

func validateBundleDirectory(directory string, limits BundleLimits, extraAllowed map[string]struct{}) error {
	if limits.MaxBundleBytes <= 0 || limits.MaxFileBytes <= 0 {
		return errors.New("bundle limits must be positive")
	}
	root := filepath.Clean(directory)
	seen := make(map[string]struct{})
	var total int64
	err := filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == root {
			return nil
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("bundle entry %q is a symlink", name)
		}
		if entry.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("bundle entry %q is not a regular file", name)
		}
		if info.Size() > limits.MaxFileBytes {
			return fmt.Errorf("bundle entry %q exceeds the per-file size bound", name)
		}
		if !allowedBundleEntry(name) {
			if _, ok := extraAllowed[name]; !ok {
				return fmt.Errorf("bundle entry %q is not expected", name)
			}
		}
		total += info.Size()
		if total > limits.MaxBundleBytes {
			return errors.New("bundle exceeds the total size bound")
		}
		seen[name] = struct{}{}
		return nil
	})
	if err != nil {
		return err
	}
	for _, required := range RequiredBundleEntries {
		if _, ok := seen[required]; !ok {
			return fmt.Errorf("bundle is missing required entry %q", required)
		}
	}
	return nil
}

// CheckDiskSpace verifies that the target directory has at least required bytes free.
func CheckDiskSpace(directory string, required int64) error {
	if required < 0 {
		return errors.New("required disk space must not be negative")
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(directory, &stat); err != nil {
		return fmt.Errorf("inspect disk space for %q: %w", directory, err)
	}
	available := int64(stat.Bavail) * stat.Bsize
	if available < required {
		return fmt.Errorf("insufficient disk space: %d available, %d required", available, required)
	}
	return nil
}
