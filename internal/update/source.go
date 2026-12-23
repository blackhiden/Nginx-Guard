package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// SourceBuildManifestName is the manifest written into a source-built bundle.
	SourceBuildManifestName = "source-build.json"
	// SourceBuildManifestSchemaVersion is the supported source-build manifest schema version.
	SourceBuildManifestSchemaVersion = 1
	// OperationSourceApply requests the helper to install a source-built bundle.
	OperationSourceApply = "source_apply"
	// SourceBuildVersionPrefix prefixes the version derived from a source commit.
	SourceBuildVersionPrefix = "v0.0.0-source."
	// DefaultSourceBuildTimeout bounds one fetch-and-build operation.
	DefaultSourceBuildTimeout = 30 * time.Minute
	// maxSourceBuildTimeout is the largest accepted source-build timeout.
	maxSourceBuildTimeout = 2 * time.Hour
	// sourceBuildTempPrefix prefixes temporary source-build directories.
	sourceBuildTempPrefix = ".source-build-"
)

// SourceBuildProgress reports one bounded stage of a source build.
type SourceBuildProgress struct {
	Stage   string `json:"stage"`
	Percent int    `json:"percent"`
	Message string `json:"message,omitempty"`
}

// SourceBuildManifest describes a locally built release bundle.
//
// It is intentionally unsigned: the source-build mode is a separate, opt-in
// trust path that trusts the configured repository, branch, and host build
// toolchain instead of the release signing key. The privileged helper verifies
// every artifact checksum against this manifest before installing.
type SourceBuildManifest struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	Commit        string     `json:"commit"`
	Repository    string     `json:"repository"`
	Branch        string     `json:"branch"`
	BuiltAt       string     `json:"built_at"`
	Artifacts     []Artifact `json:"artifacts"`
}

// canonicalSourceBuildManifest is the deterministic encoding hashed by the
// daemon and the helper. Field order is fixed and artifacts are sorted by name.
type canonicalSourceBuildManifest struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	Commit        string     `json:"commit"`
	Repository    string     `json:"repository"`
	Branch        string     `json:"branch"`
	BuiltAt       string     `json:"built_at"`
	Artifacts     []Artifact `json:"artifacts"`
}

// CanonicalBytes returns the deterministic bytes hashed for the source-build
// manifest. Artifacts are sorted by name so the encoding does not depend on
// input order.
func (manifest SourceBuildManifest) CanonicalBytes() ([]byte, error) {
	artifacts := make([]Artifact, len(manifest.Artifacts))
	copy(artifacts, manifest.Artifacts)
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	return canonicalJSON(canonicalSourceBuildManifest{
		SchemaVersion: manifest.SchemaVersion,
		Version:       manifest.Version,
		Commit:        manifest.Commit,
		Repository:    manifest.Repository,
		Branch:        manifest.Branch,
		BuiltAt:       manifest.BuiltAt,
		Artifacts:     artifacts,
	})
}

// SourceBuildManifestHash returns the SHA-256 of the canonical source-build
// manifest bytes.
func SourceBuildManifestHash(manifest SourceBuildManifest) (string, error) {
	payload, err := manifest.CanonicalBytes()
	if err != nil {
		return "", fmt.Errorf("encode canonical source-build manifest: %w", err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// ParseSourceBuildManifest strictly decodes a source-build manifest, rejecting
// unknown fields.
func ParseSourceBuildManifest(contents []byte) (SourceBuildManifest, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var manifest SourceBuildManifest
	if err := decoder.Decode(&manifest); err != nil {
		return SourceBuildManifest{}, fmt.Errorf("decode source-build manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return SourceBuildManifest{}, errors.New("source-build manifest must contain one JSON object")
	}
	return manifest, nil
}

// Validate checks the source-build manifest fields without verifying artifacts.
func (manifest SourceBuildManifest) Validate() error {
	var validationErrors []error
	if manifest.SchemaVersion != SourceBuildManifestSchemaVersion {
		validationErrors = append(validationErrors, fmt.Errorf("schema_version must be %d", SourceBuildManifestSchemaVersion))
	}
	if !validVersion(manifest.Version) {
		validationErrors = append(validationErrors, errors.New("version must be a semantic version"))
	}
	if !validSourceCommit(manifest.Commit) {
		validationErrors = append(validationErrors, errors.New("commit must be a lowercase hexadecimal SHA-1"))
	}
	if !validSourceRepository(manifest.Repository) {
		validationErrors = append(validationErrors, errors.New("repository must be an https URL"))
	}
	if !validSourceBranch(manifest.Branch) {
		validationErrors = append(validationErrors, errors.New("branch must be a safe branch name"))
	}
	if _, err := time.Parse(time.RFC3339, manifest.BuiltAt); err != nil {
		validationErrors = append(validationErrors, errors.New("built_at must be an RFC3339 timestamp"))
	}
	if len(manifest.Artifacts) == 0 {
		validationErrors = append(validationErrors, errors.New("at least one artifact is required"))
	}
	seen := make(map[string]struct{}, len(manifest.Artifacts))
	for index, artifact := range manifest.Artifacts {
		prefix := fmt.Sprintf("artifacts[%d]", index)
		if !validArtifactName(artifact.Name) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name is not a safe relative path", prefix))
		}
		if _, duplicate := seen[artifact.Name]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name %q is duplicated", prefix, artifact.Name))
		}
		seen[artifact.Name] = struct{}{}
		if !validSHA256(artifact.SHA256) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.sha256 must be 64 lowercase hex characters", prefix))
		}
		if artifact.Size <= 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.size must be positive", prefix))
		}
	}
	return errors.Join(validationErrors...)
}

func validSourceCommit(value string) bool {
	if len(value) < 7 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validSourceRepository(value string) bool {
	if !strings.HasPrefix(value, "https://") {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Host != "" && parsed.User == nil
}

func validSourceBranch(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	if strings.HasPrefix(value, "-") || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") {
		return false
	}
	if strings.Contains(value, "..") || strings.Contains(value, "//") {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.' || character == '_' || character == '-' || character == '/':
		default:
			return false
		}
	}
	return true
}

// CommandRunner runs a fixed external command with fixed arguments. It never
// invokes a shell and never accepts operator-supplied command fragments.
type CommandRunner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error)
}

// ExecCommandRunner runs a fixed command with os/exec.
type ExecCommandRunner struct{}

// Run executes the command and returns its bounded combined output.
func (ExecCommandRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = dir
	command.Env = env
	output, err := command.CombinedOutput()
	if len(output) > 64<<10 {
		output = output[len(output)-(64<<10):]
	}
	if err != nil {
		return output, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

// SourceBuilderOptions configures a SourceBuilder.
type SourceBuilderOptions struct {
	// StagingDir is the absolute directory that holds staged bundles.
	StagingDir string
	// RepositoryURL is the https repository to fetch.
	RepositoryURL string
	// Branch is the branch to fetch.
	Branch string
	// Limits bound the total and per-file bundle size.
	Limits BundleLimits
	// MaxBundleBytes bounds the built bundle; it defaults to Limits.MaxBundleBytes.
	MaxBundleBytes int64
	// Timeout bounds one fetch-and-build operation; zero uses the default.
	Timeout time.Duration
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
	// Runner runs the fixed build commands; it defaults to ExecCommandRunner.
	Runner CommandRunner
	// Progress receives bounded stage updates; it defaults to a no-op.
	Progress func(SourceBuildProgress)
}

// SourceBuilder fetches a configured repository and branch, builds the release
// locally, and stages the result atomically. It never applies an update and
// never invokes a shell.
type SourceBuilder struct {
	stagingDir     string
	repositoryURL  string
	branch         string
	limits         BundleLimits
	maxBundleBytes int64
	timeout        time.Duration
	now            func() time.Time
	runner         CommandRunner
	progress       func(SourceBuildProgress)
	mu             sync.Mutex
}

// NewSourceBuilder validates the options and returns a SourceBuilder.
func NewSourceBuilder(options SourceBuilderOptions) (*SourceBuilder, error) {
	if options.StagingDir == "" || !filepath.IsAbs(options.StagingDir) {
		return nil, errors.New("staging directory must be an absolute path")
	}
	if !validSourceRepository(options.RepositoryURL) {
		return nil, errors.New("source repository must be an https URL")
	}
	if !validSourceBranch(options.Branch) {
		return nil, errors.New("source branch must be a safe branch name")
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
	if options.Timeout <= 0 {
		options.Timeout = DefaultSourceBuildTimeout
	}
	if options.Timeout < time.Minute || options.Timeout > maxSourceBuildTimeout {
		return nil, errors.New("source build timeout must be between 1m and 2h")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Runner == nil {
		options.Runner = ExecCommandRunner{}
	}
	if options.Progress == nil {
		options.Progress = func(SourceBuildProgress) {}
	}
	return &SourceBuilder{
		stagingDir:     filepath.Clean(options.StagingDir),
		repositoryURL:  options.RepositoryURL,
		branch:         options.Branch,
		limits:         options.Limits,
		maxBundleBytes: options.MaxBundleBytes,
		timeout:        options.Timeout,
		now:            options.Now,
		runner:         options.Runner,
		progress:       options.Progress,
	}, nil
}

// Build fetches the configured repository and branch, builds the release
// locally, and stages the result atomically under staging_dir/versions/<version>.
//
// It runs only fixed commands with fixed arguments, never invokes a shell, and
// never applies an update. On any failure it removes all partial state.
func (builder *SourceBuilder) Build(ctx context.Context, progress func(SourceBuildProgress)) (StagedBundle, error) {
	if err := ctx.Err(); err != nil {
		return StagedBundle{}, err
	}
	if progress == nil {
		progress = builder.progress
	}
	report := func(stage string, percent int, message string) {
		if percent < 0 {
			percent = 0
		}
		if percent > 100 {
			percent = 100
		}
		progress(SourceBuildProgress{Stage: stage, Percent: percent, Message: message})
	}
	builder.mu.Lock()
	defer builder.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return StagedBundle{}, err
	}
	if err := os.MkdirAll(builder.stagingDir, 0o750); err != nil {
		return StagedBundle{}, fmt.Errorf("create staging directory: %w", err)
	}
	buildCtx, cancel := context.WithTimeout(ctx, builder.timeout)
	defer cancel()

	workDir, err := os.MkdirTemp(builder.stagingDir, sourceBuildTempPrefix)
	if err != nil {
		return StagedBundle{}, fmt.Errorf("create source build directory: %w", err)
	}
	defer os.RemoveAll(workDir)

	env, err := builder.buildEnvironment(workDir)
	if err != nil {
		return StagedBundle{}, err
	}
	sourceDir := filepath.Join(workDir, "source")
	report("fetching", 5, "Fetching "+builder.branch+" from the configured repository")
	if _, err := builder.runner.Run(buildCtx, workDir, env, "git", "clone", "--depth", "1", "--branch", builder.branch, "--single-branch", "--no-tags", builder.repositoryURL, sourceDir); err != nil {
		return StagedBundle{}, fmt.Errorf("fetch source: %w", err)
	}
	commitOutput, err := builder.runner.Run(buildCtx, workDir, env, "git", "-C", sourceDir, "rev-parse", "HEAD")
	if err != nil {
		return StagedBundle{}, fmt.Errorf("resolve source commit: %w", err)
	}
	commit := strings.TrimSpace(string(commitOutput))
	if !validSourceCommit(commit) {
		return StagedBundle{}, errors.New("source commit is not a lowercase hexadecimal SHA-1")
	}
	version := SourceBuildVersionPrefix + commit[:12]

	report("building", 25, "Building Go binaries")
	bundleDir := filepath.Join(workDir, "bundle")
	binDir := filepath.Join(bundleDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return StagedBundle{}, fmt.Errorf("create bundle directory: %w", err)
	}
	ldflags := "-s -w -X github.com/nginx-guard/nginx-guard/internal/build.Version=" + version
	for _, binary := range []struct {
		name string
		pkg  string
	}{
		{"nginx-guard", "./cmd/nginx-guard"},
		{"nginx-guardd", "./cmd/nginx-guardd"},
		{"nginx-guard-web", "./cmd/nginx-guard-web"},
	} {
		output := filepath.Join(binDir, binary.name)
		if _, err := builder.runner.Run(buildCtx, sourceDir, env, "go", "build", "-trimpath", "-ldflags", ldflags, "-o", output, binary.pkg); err != nil {
			return StagedBundle{}, fmt.Errorf("build %s: %w", binary.name, err)
		}
	}

	report("building", 45, "Building WebUI assets")
	if _, err := builder.runner.Run(buildCtx, sourceDir, env, "pnpm", "--dir", "web", "install", "--frozen-lockfile"); err != nil {
		return StagedBundle{}, fmt.Errorf("install WebUI dependencies: %w", err)
	}
	if _, err := builder.runner.Run(buildCtx, sourceDir, env, "pnpm", "--dir", "web", "build"); err != nil {
		return StagedBundle{}, fmt.Errorf("build WebUI assets: %w", err)
	}

	report("packaging", 60, "Packaging the release bundle")
	if err := copyTree(filepath.Join(sourceDir, "web", "dist"), filepath.Join(bundleDir, "web"), 0o644); err != nil {
		return StagedBundle{}, fmt.Errorf("package WebUI assets: %w", err)
	}
	if err := builder.packageReleaseFiles(sourceDir, bundleDir, version, commit); err != nil {
		return StagedBundle{}, err
	}
	if err := ValidateBundleDirectory(bundleDir, builder.limits); err != nil {
		return StagedBundle{}, fmt.Errorf("validate source bundle: %w", err)
	}
	artifacts, err := collectSourceArtifacts(bundleDir, builder.limits)
	if err != nil {
		return StagedBundle{}, err
	}
	builtAt := builder.now().UTC()
	manifest := SourceBuildManifest{
		SchemaVersion: SourceBuildManifestSchemaVersion,
		Version:       version,
		Commit:        commit,
		Repository:    builder.repositoryURL,
		Branch:        builder.branch,
		BuiltAt:       builtAt.Format(time.RFC3339),
		Artifacts:     artifacts,
	}
	if err := manifest.Validate(); err != nil {
		return StagedBundle{}, fmt.Errorf("validate source-build manifest: %w", err)
	}
	manifestHash, err := SourceBuildManifestHash(manifest)
	if err != nil {
		return StagedBundle{}, err
	}
	if err := writeSourceBuildManifest(bundleDir, manifest); err != nil {
		return StagedBundle{}, err
	}
	if err := writeStagedMarker(bundleDir, StagedMarker{
		SchemaVersion: stagedMarkerSchemaVersion,
		Version:       version,
		ManifestHash:  manifestHash,
		Artifacts:     artifacts,
		StagedAt:      builtAt.Format(time.RFC3339),
	}); err != nil {
		return StagedBundle{}, err
	}
	if err := ValidateSourceStagedBundleDirectory(bundleDir, builder.limits); err != nil {
		return StagedBundle{}, fmt.Errorf("validate staged source bundle: %w", err)
	}

	report("staging", 65, "Staging the verified source build")
	finalDir, err := commitStagedDir(builder.stagingDir, bundleDir, version)
	if err != nil {
		return StagedBundle{}, err
	}
	report("staged", 70, "Source build staged")
	return StagedBundle{
		Version:      version,
		Path:         finalDir,
		ManifestHash: manifestHash,
		Artifacts:    artifacts,
		StagedAt:     builtAt,
	}, nil
}

func (builder *SourceBuilder) buildEnvironment(workDir string) ([]string, error) {
	directories := map[string]string{
		"home":     filepath.Join(workDir, "home"),
		"tmp":      filepath.Join(workDir, "tmp"),
		"gocache":  filepath.Join(workDir, "go-cache"),
		"gomod":    filepath.Join(workDir, "go-mod"),
		"gopath":   filepath.Join(workDir, "go"),
		"pnpm":     filepath.Join(workDir, "pnpm"),
		"xdgcache": filepath.Join(workDir, "xdg-cache"),
		"xdgdata":  filepath.Join(workDir, "xdg-data"),
		"npmcache": filepath.Join(workDir, "npm-cache"),
	}
	for _, directory := range directories {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return nil, fmt.Errorf("create build directory: %w", err)
		}
	}
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/bin:/usr/bin:/bin"
	}
	return []string{
		"PATH=" + path,
		"HOME=" + directories["home"],
		"TMPDIR=" + directories["tmp"],
		"GOCACHE=" + directories["gocache"],
		"GOMODCACHE=" + directories["gomod"],
		"GOPATH=" + directories["gopath"],
		"GOTOOLCHAIN=local",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"PNPM_HOME=" + directories["pnpm"],
		"XDG_CACHE_HOME=" + directories["xdgcache"],
		"XDG_DATA_HOME=" + directories["xdgdata"],
		"npm_config_cache=" + directories["npmcache"],
		"NODE_OPTIONS=--jitless",
	}, nil
}

func (builder *SourceBuilder) packageReleaseFiles(sourceDir, bundleDir, version, commit string) error {
	copies := []struct {
		source string
		target string
		mode   os.FileMode
	}{
		{"configs/config.example.yaml", "configs/config.example.yaml", 0o644},
		{"configs/web-abuse-default.example.yaml", "configs/policies.d/web-abuse-default.example.yaml", 0o644},
		{"deploy/systemd/nginx-guardd.service", "nginx-guardd.service", 0o644},
		{"deploy/systemd/nginx-guard-web.service", "nginx-guard-web.service", 0o644},
		{"deploy/systemd/nginx-guard.tmpfiles", "nginx-guard.tmpfiles", 0o644},
		{"deploy/debian/install.sh", "install-debian.sh", 0o755},
	}
	for _, item := range copies {
		source := filepath.Join(sourceDir, filepath.FromSlash(item.source))
		target := filepath.Join(bundleDir, filepath.FromSlash(item.target))
		if err := copyFile(source, target, item.mode); err != nil {
			return fmt.Errorf("package %s: %w", item.source, err)
		}
	}
	for _, directory := range []string{"deploy/nginx", "deploy/prometheus"} {
		source := filepath.Join(sourceDir, filepath.FromSlash(directory))
		target := filepath.Join(bundleDir, filepath.Base(directory))
		if err := copyTree(source, target, 0o644); err != nil {
			return fmt.Errorf("package %s: %w", directory, err)
		}
	}
	metadata := fmt.Sprintf("version=%s\ncommit=%s\nbuild_date=%s\n", version, commit, builder.now().UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(bundleDir, "BUILD-METADATA"), []byte(metadata), 0o600); err != nil {
		return fmt.Errorf("write build metadata: %w", err)
	}
	return nil
}

func collectSourceArtifacts(bundleDir string, limits BundleLimits) ([]Artifact, error) {
	root := filepath.Clean(bundleDir)
	var artifacts []Artifact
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
		if name == SourceBuildManifestName || name == StagedMarkerName {
			return nil
		}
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
		total += info.Size()
		if total > limits.MaxBundleBytes {
			return errors.New("bundle exceeds the total size bound")
		}
		file, err := os.Open(current)
		if err != nil {
			return err
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(hasher, io.LimitReader(file, info.Size()+1))
		file.Close()
		if copyErr != nil {
			return copyErr
		}
		if written != info.Size() {
			return fmt.Errorf("bundle entry %q changed while hashing", name)
		}
		artifacts = append(artifacts, Artifact{Name: name, SHA256: hex.EncodeToString(hasher.Sum(nil)), Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	return artifacts, nil
}

func writeSourceBuildManifest(directory string, manifest SourceBuildManifest) error {
	contents, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode source-build manifest: %w", err)
	}
	contents = append(contents, '\n')
	if err := os.WriteFile(filepath.Join(directory, SourceBuildManifestName), contents, 0o600); err != nil {
		return fmt.Errorf("write source-build manifest: %w", err)
	}
	return nil
}

// VerifySourceStagedBundle re-verifies a staged source-built bundle against its
// source-build manifest and every artifact checksum. It never mutates the
// staging directory and never applies an update.
func VerifySourceStagedBundle(stagedDir string, limits BundleLimits) (VerifiedBundle, error) {
	if stagedDir == "" || !filepath.IsAbs(stagedDir) {
		return VerifiedBundle{}, errors.New("staged bundle path must be absolute")
	}
	if limits.MaxBundleBytes <= 0 || limits.MaxFileBytes <= 0 {
		return VerifiedBundle{}, errors.New("bundle limits must be positive")
	}
	root := filepath.Clean(stagedDir)
	info, err := os.Lstat(root)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("inspect staged bundle: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return VerifiedBundle{}, errors.New("staged bundle is not a regular directory")
	}
	stagedMarkerContents, err := readBoundedSourceFile(filepath.Join(root, StagedMarkerName), limits.MaxFileBytes)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("read staged marker: %w", err)
	}
	var stagedMarker StagedMarker
	if err := json.Unmarshal(stagedMarkerContents, &stagedMarker); err != nil {
		return VerifiedBundle{}, fmt.Errorf("decode staged marker: %w", err)
	}
	if stagedMarker.SchemaVersion != stagedMarkerSchemaVersion {
		return VerifiedBundle{}, fmt.Errorf("staged marker schema_version must be %d", stagedMarkerSchemaVersion)
	}
	manifestContents, err := readBoundedSourceFile(filepath.Join(root, SourceBuildManifestName), limits.MaxFileBytes)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("read source-build manifest: %w", err)
	}
	manifest, err := ParseSourceBuildManifest(manifestContents)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if err := manifest.Validate(); err != nil {
		return VerifiedBundle{}, fmt.Errorf("validate source-build manifest: %w", err)
	}
	if manifest.Version != stagedMarker.Version {
		return VerifiedBundle{}, errors.New("source-build manifest version does not match the staged marker")
	}
	manifestHash, err := SourceBuildManifestHash(manifest)
	if err != nil {
		return VerifiedBundle{}, err
	}
	if manifestHash != stagedMarker.ManifestHash {
		return VerifiedBundle{}, errors.New("source-build manifest hash does not match the staged marker")
	}
	releaseManifest := Manifest{
		SchemaVersion:    ManifestSchemaVersion,
		Version:          manifest.Version,
		Commit:           manifest.Commit,
		BuildDate:        manifest.BuiltAt,
		Channel:          ChannelStable,
		MinSchemaVersion: 1,
		MaxSchemaVersion: 1,
		Arch:             runtime.GOOS + "/" + runtime.GOARCH,
		Artifacts:        manifest.Artifacts,
	}
	if err := VerifyBundle(releaseManifest, root, limits.MaxFileBytes); err != nil {
		return VerifiedBundle{}, fmt.Errorf("verify source bundle: %w", err)
	}
	if err := ValidateSourceStagedBundleDirectory(root, limits); err != nil {
		return VerifiedBundle{}, fmt.Errorf("validate staged source bundle: %w", err)
	}
	return VerifiedBundle{
		Version:      manifest.Version,
		Path:         root,
		Manifest:     releaseManifest,
		ManifestHash: manifestHash,
		Artifacts:    manifest.Artifacts,
		MaxFileBytes: limits.MaxFileBytes,
	}, nil
}

func readBoundedSourceFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("file size bound must be positive")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("file is not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, errors.New("file exceeds the size bound")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(contents)) > maxBytes {
		return nil, errors.New("file exceeds the size bound")
	}
	return contents, nil
}
