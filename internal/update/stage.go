package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// StagedMarkerName is the marker file written into every staged bundle.
	StagedMarkerName = "staged.json"
	// stagedMarkerSchemaVersion is the supported staged marker schema version.
	stagedMarkerSchemaVersion = 1
	// stagedVersionsDir is the subdirectory that holds versioned staged bundles.
	stagedVersionsDir = "versions"
	// stagingTempPrefix prefixes temporary staging files and directories.
	stagingTempPrefix = ".staging-"
)

// StagedMarker is the bounded marker written into a staged bundle directory.
// It records the manifest hash and the artifact hashes that were verified.
type StagedMarker struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	ManifestHash  string     `json:"manifest_hash"`
	Artifacts     []Artifact `json:"artifacts"`
	StagedAt      string     `json:"staged_at"`
}

// StagedBundle is the result of a successful staging operation.
type StagedBundle struct {
	Version       string
	Path          string
	ManifestHash  string
	ArchiveSHA256 string
	Artifacts     []Artifact
	StagedAt      time.Time
}

// StagerOptions configures a Stager.
type StagerOptions struct {
	// StagingDir is the absolute directory that holds staged bundles.
	StagingDir string
	// Limits bound the total and per-file bundle size.
	Limits BundleLimits
	// MaxBundleBytes bounds the downloaded archive; it defaults to Limits.MaxBundleBytes.
	MaxBundleBytes int64
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
	// CheckDiskSpace verifies free space; it defaults to CheckDiskSpace.
	CheckDiskSpace func(directory string, required int64) error
}

// Stager downloads, verifies, and stages a release bundle atomically.
//
// A Stager serializes concurrent staging operations so two bundles are never
// extracted into the same staging directory at the same time. It never applies
// an update and never touches the install layout.
type Stager struct {
	stagingDir     string
	limits         BundleLimits
	maxBundleBytes int64
	now            func() time.Time
	checkDiskSpace func(string, int64) error
	mu             sync.Mutex
}

// NewStager validates the options and returns a Stager.
func NewStager(options StagerOptions) (*Stager, error) {
	if options.StagingDir == "" || !filepath.IsAbs(options.StagingDir) {
		return nil, errors.New("staging directory must be an absolute path")
	}
	if options.Limits.MaxBundleBytes <= 0 || options.Limits.MaxFileBytes <= 0 {
		return nil, errors.New("bundle limits must be positive")
	}
	if options.MaxBundleBytes <= 0 {
		options.MaxBundleBytes = options.Limits.MaxBundleBytes
	}
	if options.MaxBundleBytes > options.Limits.MaxBundleBytes {
		return nil, errors.New("max bundle bytes must not exceed the bundle limit")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.CheckDiskSpace == nil {
		options.CheckDiskSpace = CheckDiskSpace
	}
	return &Stager{
		stagingDir:     filepath.Clean(options.StagingDir),
		limits:         options.Limits,
		maxBundleBytes: options.MaxBundleBytes,
		now:            options.Now,
		checkDiskSpace: options.CheckDiskSpace,
	}, nil
}

// Stage downloads, verifies, and stages a bundle atomically.
//
// The bundle reader is a gzipped tar archive whose files must match the
// manifest artifacts. Stage streams the archive to a temporary file under the
// staging directory, validates the archive layout, extracts it into a temporary
// versioned directory, verifies every extracted file against the manifest,
// writes a staged.json marker, and atomically renames the directory into
// staging_dir/versions/<version>. On any failure it removes all partial state.
//
// Concurrent calls are serialized. Stage never applies an update.
func (stager *Stager) Stage(ctx context.Context, manifest Manifest, bundle io.Reader) (StagedBundle, error) {
	if err := manifest.Validate(); err != nil {
		return StagedBundle{}, fmt.Errorf("validate manifest: %w", err)
	}
	if bundle == nil {
		return StagedBundle{}, errors.New("bundle reader is required")
	}
	if err := ctx.Err(); err != nil {
		return StagedBundle{}, err
	}

	stager.mu.Lock()
	defer stager.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return StagedBundle{}, err
	}
	if err := os.MkdirAll(stager.stagingDir, 0o750); err != nil {
		return StagedBundle{}, fmt.Errorf("create staging directory: %w", err)
	}

	// Require room for the archive plus the extracted bundle.
	required := stager.maxBundleBytes + stager.limits.MaxBundleBytes
	if err := stager.checkDiskSpace(stager.stagingDir, required); err != nil {
		return StagedBundle{}, fmt.Errorf("check disk space: %w", err)
	}

	archivePath, archiveHash, err := stager.streamArchive(ctx, bundle)
	if err != nil {
		return StagedBundle{}, err
	}
	defer os.Remove(archivePath)

	if err := validateArchiveFile(archivePath, stager.limits); err != nil {
		return StagedBundle{}, err
	}

	tempDir, err := os.MkdirTemp(stager.stagingDir, stagingTempPrefix+manifest.Version+"-")
	if err != nil {
		return StagedBundle{}, fmt.Errorf("create staging directory: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(tempDir)
		}
	}()

	if err := extractArchive(archivePath, tempDir, stager.limits); err != nil {
		return StagedBundle{}, err
	}
	if err := VerifyBundle(manifest, tempDir, stager.limits.MaxFileBytes); err != nil {
		return StagedBundle{}, fmt.Errorf("verify bundle: %w", err)
	}
	if err := ValidateBundleDirectory(tempDir, stager.limits); err != nil {
		return StagedBundle{}, fmt.Errorf("validate bundle: %w", err)
	}

	manifestHash, err := manifestHash(manifest)
	if err != nil {
		return StagedBundle{}, err
	}
	stagedAt := stager.now().UTC()
	artifacts := sortedArtifacts(manifest.Artifacts)
	if err := writeStagedMarker(tempDir, StagedMarker{
		SchemaVersion: stagedMarkerSchemaVersion,
		Version:       manifest.Version,
		ManifestHash:  manifestHash,
		Artifacts:     artifacts,
		StagedAt:      stagedAt.Format(time.RFC3339),
	}); err != nil {
		return StagedBundle{}, err
	}

	finalDir, err := stager.commit(tempDir, manifest.Version)
	if err != nil {
		return StagedBundle{}, err
	}
	committed = true

	return StagedBundle{
		Version:       manifest.Version,
		Path:          finalDir,
		ManifestHash:  manifestHash,
		ArchiveSHA256: archiveHash,
		Artifacts:     artifacts,
		StagedAt:      stagedAt,
	}, nil
}

// commit atomically renames the temporary directory into the versioned layout.
func (stager *Stager) commit(tempDir, version string) (string, error) {
	return commitStagedDir(stager.stagingDir, tempDir, version)
}

// commitStagedDir atomically renames a temporary bundle directory into the
// versioned staging layout. It preserves an existing version directory until
// the new directory is committed and restores it on failure.
func commitStagedDir(stagingDir, tempDir, version string) (string, error) {
	finalDir := filepath.Join(stagingDir, stagedVersionsDir, version)
	if err := os.MkdirAll(filepath.Dir(finalDir), 0o750); err != nil {
		return "", fmt.Errorf("create versions directory: %w", err)
	}
	var backupDir string
	if _, err := os.Lstat(finalDir); err == nil {
		backupDir = finalDir + ".old"
		if err := os.RemoveAll(backupDir); err != nil {
			return "", fmt.Errorf("clear previous backup: %w", err)
		}
		if err := os.Rename(finalDir, backupDir); err != nil {
			return "", fmt.Errorf("move previous staged bundle aside: %w", err)
		}
	}
	if err := os.Rename(tempDir, finalDir); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, finalDir)
		}
		return "", fmt.Errorf("commit staged bundle: %w", err)
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}
	return finalDir, nil
}

// streamArchive copies the bundle to a temporary file, bounded by maxBundleBytes,
// and returns the file path and its SHA-256.
func (stager *Stager) streamArchive(ctx context.Context, bundle io.Reader) (string, string, error) {
	file, err := os.CreateTemp(stager.stagingDir, stagingTempPrefix+"archive-*")
	if err != nil {
		return "", "", fmt.Errorf("create temporary archive: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			file.Close()
			os.Remove(file.Name())
		}
	}()

	hasher := sha256.New()
	reader := &contextReader{ctx: ctx, reader: io.LimitReader(bundle, stager.maxBundleBytes+1)}
	written, err := io.Copy(io.MultiWriter(file, hasher), reader)
	if err != nil {
		return "", "", fmt.Errorf("stream bundle: %w", err)
	}
	if written > stager.maxBundleBytes {
		return "", "", errors.New("bundle exceeds the size bound")
	}
	if err := file.Sync(); err != nil {
		return "", "", fmt.Errorf("sync temporary archive: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", "", fmt.Errorf("close temporary archive: %w", err)
	}
	cleanup = false
	return file.Name(), hex.EncodeToString(hasher.Sum(nil)), nil
}

// validateArchiveFile validates a gzipped tar archive on disk.
func validateArchiveFile(archivePath string, limits BundleLimits) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open bundle archive: %w", err)
	}
	defer file.Close()
	if err := ValidateBundleArchive(file, limits); err != nil {
		return fmt.Errorf("validate bundle archive: %w", err)
	}
	return nil
}

// extractArchive extracts a validated gzipped tar archive into destination.
// It re-applies the allowlist and size checks so extraction never trusts the
// archive contents even if validation and extraction disagree.
func extractArchive(archivePath, destination string, limits BundleLimits) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open bundle archive: %w", err)
	}
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open bundle archive: %w", err)
	}
	defer gzipReader.Close()

	root := filepath.Clean(destination)
	tarReader := tar.NewReader(gzipReader)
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
		if name == "." || name == "" {
			continue
		}
		if err := validateBundleEntry(name, header, limits); err != nil {
			return err
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			return fmt.Errorf("bundle entry %q escapes the staging directory", header.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return fmt.Errorf("create bundle directory: %w", err)
		}
		if err := writeExtractedFile(target, tarReader, header.Size); err != nil {
			return err
		}
		total += header.Size
		if total > limits.MaxBundleBytes {
			return errors.New("bundle exceeds the total size bound")
		}
	}
	return nil
}

// writeExtractedFile writes exactly size bytes from reader to a new file.
func writeExtractedFile(target string, reader io.Reader, size int64) error {
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create bundle file: %w", err)
	}
	written, err := io.Copy(file, io.LimitReader(reader, size))
	if err != nil {
		file.Close()
		return fmt.Errorf("write bundle file: %w", err)
	}
	if written != size {
		file.Close()
		return fmt.Errorf("bundle file %q is truncated", target)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close bundle file: %w", err)
	}
	return nil
}

// StagedMarkerSchemaVersion is the supported staged marker schema version.
//
// It is exported so the daemon can re-verify a staged bundle before writing an
// authorization marker without duplicating the staging contract.
const StagedMarkerSchemaVersion = stagedMarkerSchemaVersion

// ManifestHash returns the SHA-256 of the canonical manifest bytes.
//
// It is the same hash the Stager records in staged.json and the authorization
// marker binds to, so callers can re-verify a staged bundle without duplicating
// the canonicalization contract.
func ManifestHash(manifest Manifest) (string, error) {
	return manifestHash(manifest)
}

// manifestHash returns the SHA-256 of the canonical manifest bytes.
func manifestHash(manifest Manifest) (string, error) {
	payload, err := manifest.CanonicalBytes()
	if err != nil {
		return "", fmt.Errorf("encode canonical manifest: %w", err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// sortedArtifacts returns a name-sorted copy of the artifacts.
func sortedArtifacts(artifacts []Artifact) []Artifact {
	sorted := make([]Artifact, len(artifacts))
	copy(sorted, artifacts)
	sort.Slice(sorted, func(left, right int) bool {
		return sorted[left].Name < sorted[right].Name
	})
	return sorted
}

// writeStagedMarker writes the staged.json marker into the staged directory.
func writeStagedMarker(directory string, marker StagedMarker) error {
	contents, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return fmt.Errorf("encode staged marker: %w", err)
	}
	contents = append(contents, '\n')
	if err := os.WriteFile(filepath.Join(directory, StagedMarkerName), contents, 0o600); err != nil {
		return fmt.Errorf("write staged marker: %w", err)
	}
	return nil
}

// contextReader aborts a read when the context is cancelled.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *contextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}
