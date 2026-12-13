package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// manifestForEntries builds a valid manifest whose artifacts match the bundle entries.
func manifestForEntries(entries map[string][]byte) Manifest {
	manifest := testManifest()
	manifest.Artifacts = nil
	for name, contents := range entries {
		manifest.Artifacts = append(manifest.Artifacts, artifactFor(name, contents))
	}
	sort.Slice(manifest.Artifacts, func(left, right int) bool {
		return manifest.Artifacts[left].Name < manifest.Artifacts[right].Name
	})
	return manifest
}

func newTestStager(t *testing.T, stagingDir string, options StagerOptions) *Stager {
	t.Helper()
	options.StagingDir = stagingDir
	if options.Limits.MaxBundleBytes == 0 {
		options.Limits = defaultLimits()
	}
	stager, err := NewStager(options)
	if err != nil {
		t.Fatalf("NewStager() returned an error: %v", err)
	}
	return stager
}

// assertNoPartialStaging fails when the staging directory retains any entry.
func assertNoPartialStaging(t *testing.T, stagingDir string) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatalf("read staging directory: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("staging directory is not clean: %v", names)
	}
}

func TestStagerStagesVerifiedBundle(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})

	staged, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("Stage() rejected a valid bundle: %v", err)
	}
	if staged.Version != manifest.Version {
		t.Fatalf("staged version = %q, want %q", staged.Version, manifest.Version)
	}
	wantPath := filepath.Join(stagingDir, stagedVersionsDir, manifest.Version)
	if staged.Path != wantPath {
		t.Fatalf("staged path = %q, want %q", staged.Path, wantPath)
	}
	if staged.ManifestHash == "" || staged.ArchiveSHA256 == "" {
		t.Fatal("staged bundle is missing hashes")
	}

	contents, err := os.ReadFile(filepath.Join(staged.Path, StagedMarkerName))
	if err != nil {
		t.Fatalf("read staged marker: %v", err)
	}
	var marker StagedMarker
	if err := json.Unmarshal(contents, &marker); err != nil {
		t.Fatalf("decode staged marker: %v", err)
	}
	if marker.SchemaVersion != stagedMarkerSchemaVersion || marker.Version != manifest.Version {
		t.Fatalf("staged marker = %#v", marker)
	}
	if marker.ManifestHash != staged.ManifestHash {
		t.Fatalf("marker manifest hash = %q, want %q", marker.ManifestHash, staged.ManifestHash)
	}
	if len(marker.Artifacts) != len(manifest.Artifacts) {
		t.Fatalf("marker artifacts = %d, want %d", len(marker.Artifacts), len(manifest.Artifacts))
	}
	for _, artifact := range manifest.Artifacts {
		if _, err := os.Stat(filepath.Join(staged.Path, filepath.FromSlash(artifact.Name))); err != nil {
			t.Fatalf("staged artifact %q is missing: %v", artifact.Name, err)
		}
	}
	// The temporary archive must not survive a successful stage.
	assertNoTempFiles(t, stagingDir)
}

func assertNoTempFiles(t *testing.T, stagingDir string) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("read staging directory: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), stagingTempPrefix) {
			t.Fatalf("temporary staging entry survived: %q", entry.Name())
		}
	}
}

func TestStagerRejectsChecksumMismatch(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	manifest.Artifacts[0].SHA256 = strings.Repeat("0", 64)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})

	if _, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle)); err == nil {
		t.Fatal("Stage() accepted a checksum mismatch")
	}
	assertNoPartialStaging(t, stagingDir)
}

func TestStagerRejectsInsufficientDiskSpace(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{
		CheckDiskSpace: func(string, int64) error {
			return errors.New("disk full")
		},
	})

	if _, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle)); err == nil {
		t.Fatal("Stage() accepted insufficient disk space")
	}
	assertNoPartialStaging(t, stagingDir)
}

func TestStagerRejectsOversizedBundle(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{
		Limits:         defaultLimits(),
		MaxBundleBytes: 16,
	})

	if _, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle)); err == nil {
		t.Fatal("Stage() accepted an oversized bundle")
	}
	assertNoPartialStaging(t, stagingDir)
}

func TestStagerRejectsInvalidManifest(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	manifest.Version = "not-a-version"
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})

	if _, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle)); err == nil {
		t.Fatal("Stage() accepted an invalid manifest")
	}
	assertNoPartialStaging(t, stagingDir)
}

func TestStagerSerializesConcurrentStaging(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()

	var current, maxConcurrent int32
	stager := newTestStager(t, stagingDir, StagerOptions{
		CheckDiskSpace: func(string, int64) error {
			active := atomic.AddInt32(&current, 1)
			for {
				observed := atomic.LoadInt32(&maxConcurrent)
				if active <= observed || atomic.CompareAndSwapInt32(&maxConcurrent, observed, active) {
					break
				}
			}
			time.Sleep(10 * time.Millisecond)
			atomic.AddInt32(&current, -1)
			return nil
		},
	})

	const workers = 4
	var waitGroup sync.WaitGroup
	errs := make(chan error, workers)
	for index := 0; index < workers; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			_, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle))
			errs <- err
		}()
	}
	waitGroup.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Stage() failed: %v", err)
		}
	}
	if got := atomic.LoadInt32(&maxConcurrent); got != 1 {
		t.Fatalf("max concurrent staging = %d, want 1", got)
	}
	assertNoTempFiles(t, stagingDir)
}

func TestNewStagerValidatesOptions(t *testing.T) {
	t.Parallel()

	cases := map[string]StagerOptions{
		"relative staging dir": {StagingDir: "updates", Limits: defaultLimits()},
		"zero limits":          {StagingDir: t.TempDir()},
		"max above limit":      {StagingDir: t.TempDir(), Limits: defaultLimits(), MaxBundleBytes: 1 << 30},
	}
	for name, options := range cases {
		if _, err := NewStager(options); err == nil {
			t.Errorf("%s: NewStager() accepted invalid options", name)
		}
	}
}

func TestStagerHonorsContextCancellation(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := stager.Stage(ctx, manifest, bytes.NewReader(bundle)); err == nil {
		t.Fatal("Stage() accepted a cancelled context")
	}
	assertNoPartialStaging(t, stagingDir)
}

func TestStagerRestagesSameVersionAtomically(t *testing.T) {
	t.Parallel()

	entries := validBundleEntries()
	manifest := manifestForEntries(entries)
	bundle := buildBundle(t, entries)
	stagingDir := t.TempDir()
	stager := newTestStager(t, stagingDir, StagerOptions{})

	first, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("first Stage() returned an error: %v", err)
	}
	second, err := stager.Stage(context.Background(), manifest, bytes.NewReader(bundle))
	if err != nil {
		t.Fatalf("second Stage() returned an error: %v", err)
	}
	if first.Path != second.Path {
		t.Fatalf("re-staged path = %q, want %q", second.Path, first.Path)
	}
	if _, err := os.Stat(second.Path + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("re-staging left a backup directory behind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(second.Path, StagedMarkerName)); err != nil {
		t.Fatalf("re-staged bundle is missing the staged marker: %v", err)
	}
	assertNoTempFiles(t, stagingDir)
}
