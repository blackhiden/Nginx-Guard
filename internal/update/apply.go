package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// AuthorizationMarkerName is the daemon-written marker the helper watches.
	AuthorizationMarkerName = "authorization.json"
	// AuthorizationMarkerSchemaVersion is the supported authorization marker schema version.
	AuthorizationMarkerSchemaVersion = 1
	// OperationApply requests the apply procedure.
	OperationApply = "apply"
	// OperationRollback requests the rollback procedure.
	OperationRollback = "rollback"
	// DefaultMaxMarkerBytes bounds the authorization marker.
	DefaultMaxMarkerBytes int64 = 64 << 10
	// DefaultMarkerMaxAge bounds how old an authorization marker may be.
	DefaultMarkerMaxAge = 15 * time.Minute
	// DefaultMarkerClockSkew bounds how far in the future a marker may be issued.
	DefaultMarkerClockSkew = time.Minute
	// DefaultMaxBundleBytes bounds a staged bundle when no explicit bound is configured.
	DefaultMaxBundleBytes int64 = 268435456
	// DefaultMaxFileBytes bounds a single staged file when no explicit bound is configured.
	DefaultMaxFileBytes int64 = 268435456
	// DefaultPublicKeyPath is the fixed, root-owned release public key file.
	//
	// The helper reads the pinned Ed25519 release public key from this path. It
	// is a compile-time constant, not a command-line argument, so the helper
	// never accepts an arbitrary key path.
	DefaultPublicKeyPath = "/etc/nginx-guard/update-public-key"
)

var (
	// ErrApplyNotImplemented reports that the apply procedure is owned by UPD-031.
	ErrApplyNotImplemented = errors.New("apply procedure is not implemented")
	// ErrRollbackNotImplemented reports that the rollback procedure is owned by UPD-034.
	ErrRollbackNotImplemented = errors.New("rollback procedure is not implemented")
)

// AuthorizationMarker is the bounded daemon-written authorization document.
//
// The marker is the only input the root helper trusts. It binds the requested
// operation and target version to the canonical manifest hash of the staged
// bundle. The helper re-verifies the marker, the manifest signature, and every
// artifact checksum before the apply or rollback procedure runs.
type AuthorizationMarker struct {
	SchemaVersion int    `json:"schema_version"`
	Operation     string `json:"operation"`
	Version       string `json:"version"`
	ManifestHash  string `json:"manifest_hash"`
	Nonce         string `json:"nonce"`
	IssuedAt      string `json:"issued_at"`
	Actor         string `json:"actor"`
}

// ParseAuthorizationMarker strictly decodes a marker, rejecting unknown fields.
func ParseAuthorizationMarker(contents []byte) (AuthorizationMarker, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var marker AuthorizationMarker
	if err := decoder.Decode(&marker); err != nil {
		return AuthorizationMarker{}, fmt.Errorf("decode authorization marker: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return AuthorizationMarker{}, errors.New("authorization marker must contain one JSON object")
	}
	return marker, nil
}

// Validate checks the marker fields without checking freshness.
func (marker AuthorizationMarker) Validate() error {
	var validationErrors []error
	if marker.SchemaVersion != AuthorizationMarkerSchemaVersion {
		validationErrors = append(validationErrors, fmt.Errorf("schema_version must be %d", AuthorizationMarkerSchemaVersion))
	}
	if marker.Operation != OperationApply && marker.Operation != OperationRollback {
		validationErrors = append(validationErrors, fmt.Errorf("operation must be %q or %q", OperationApply, OperationRollback))
	}
	if !validVersion(marker.Version) {
		validationErrors = append(validationErrors, errors.New("version must be a semantic version"))
	}
	if !validSHA256(marker.ManifestHash) {
		validationErrors = append(validationErrors, errors.New("manifest_hash must be 64 lowercase hex characters"))
	}
	if marker.Nonce == "" || len(marker.Nonce) > 128 || strings.ContainsAny(marker.Nonce, "\r\n\x00") {
		validationErrors = append(validationErrors, errors.New("nonce is required and bounded"))
	}
	if marker.Actor == "" || len(marker.Actor) > 256 || strings.ContainsAny(marker.Actor, "\r\n\x00") {
		validationErrors = append(validationErrors, errors.New("actor is required and bounded"))
	}
	if _, err := time.Parse(time.RFC3339, marker.IssuedAt); err != nil {
		validationErrors = append(validationErrors, errors.New("issued_at must be an RFC3339 timestamp"))
	}
	return errors.Join(validationErrors...)
}

// VerifyFreshness rejects a marker that is stale or issued too far in the future.
func (marker AuthorizationMarker) VerifyFreshness(now time.Time, maxAge, clockSkew time.Duration) error {
	issuedAt, err := time.Parse(time.RFC3339, marker.IssuedAt)
	if err != nil {
		return errors.New("issued_at must be an RFC3339 timestamp")
	}
	if maxAge <= 0 {
		return errors.New("marker max age must be positive")
	}
	if clockSkew < 0 {
		return errors.New("clock skew must not be negative")
	}
	if issuedAt.After(now.Add(clockSkew)) {
		return errors.New("authorization marker is issued in the future")
	}
	if now.Sub(issuedAt) > maxAge {
		return errors.New("authorization marker is stale")
	}
	return nil
}

// VerifiedBundle is the result of re-verifying a staged bundle.
type VerifiedBundle struct {
	Version      string
	Path         string
	Manifest     Manifest
	ManifestHash string
	Artifacts    []Artifact
}

// ExecutorOptions configures an Executor.
type ExecutorOptions struct {
	// StagingDir is the absolute directory that holds staged bundles.
	StagingDir string
	// MarkerPath is the absolute path of the daemon-written authorization marker.
	MarkerPath string
	// PublicKey is the pinned Ed25519 release public key.
	PublicKey ed25519.PublicKey
	// Limits bound the staged bundle; zero values use the defaults.
	Limits BundleLimits
	// MaxMarkerBytes bounds the authorization marker; zero uses the default.
	MaxMarkerBytes int64
	// MaxManifestBytes bounds the staged manifest and staged marker; zero uses the default.
	MaxManifestBytes int64
	// MaxMarkerAge bounds marker age; zero uses the default.
	MaxMarkerAge time.Duration
	// ClockSkew bounds future-dated markers; zero uses the default.
	ClockSkew time.Duration
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
	// ReadFile reads a bounded file; it defaults to os.ReadFile.
	ReadFile func(string) ([]byte, error)
}

// Executor re-verifies a daemon authorization marker and staged bundle.
//
// An Executor never accepts arbitrary commands or paths. It reads only the
// configured marker and the staged bundle it names, and it never invokes a
// shell. The apply and rollback procedures are owned by UPD-031 and UPD-034;
// this task implements the verification gate they run first.
type Executor struct {
	stagingDir       string
	markerPath       string
	publicKey        ed25519.PublicKey
	limits           BundleLimits
	maxMarkerBytes   int64
	maxManifestBytes int64
	maxMarkerAge     time.Duration
	clockSkew        time.Duration
	now              func() time.Time
	readFile         func(string) ([]byte, error)
}

// NewExecutor validates the options and returns an Executor.
func NewExecutor(options ExecutorOptions) (*Executor, error) {
	if options.StagingDir == "" || !filepath.IsAbs(options.StagingDir) {
		return nil, errors.New("staging directory must be an absolute path")
	}
	if options.MarkerPath == "" || !filepath.IsAbs(options.MarkerPath) {
		return nil, errors.New("authorization marker path must be an absolute path")
	}
	if len(options.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("update executor requires a valid Ed25519 public key")
	}
	if options.Limits.MaxBundleBytes <= 0 || options.Limits.MaxFileBytes <= 0 {
		options.Limits = BundleLimits{MaxBundleBytes: DefaultMaxBundleBytes, MaxFileBytes: DefaultMaxFileBytes}
	}
	if options.MaxMarkerBytes <= 0 {
		options.MaxMarkerBytes = DefaultMaxMarkerBytes
	}
	if options.MaxManifestBytes <= 0 {
		options.MaxManifestBytes = DefaultMaxManifestBytes
	}
	if options.MaxMarkerAge <= 0 {
		options.MaxMarkerAge = DefaultMarkerMaxAge
	}
	if options.ClockSkew < 0 {
		return nil, errors.New("clock skew must not be negative")
	}
	if options.ClockSkew == 0 {
		options.ClockSkew = DefaultMarkerClockSkew
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.ReadFile == nil {
		options.ReadFile = os.ReadFile
	}
	return &Executor{
		stagingDir:       filepath.Clean(options.StagingDir),
		markerPath:       filepath.Clean(options.MarkerPath),
		publicKey:        options.PublicKey,
		limits:           options.Limits,
		maxMarkerBytes:   options.MaxMarkerBytes,
		maxManifestBytes: options.MaxManifestBytes,
		maxMarkerAge:     options.MaxMarkerAge,
		clockSkew:        options.ClockSkew,
		now:              options.Now,
		readFile:         options.ReadFile,
	}, nil
}

// Verify re-verifies the marker, the manifest signature, and every artifact checksum.
//
// It returns the parsed marker and the verified staged bundle. It never mutates
// the install layout, the staging directory, or any service.
func (executor *Executor) Verify(ctx context.Context) (AuthorizationMarker, VerifiedBundle, error) {
	if err := ctx.Err(); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	markerContents, err := readBoundedFile(executor.markerPath, executor.maxMarkerBytes, executor.readFile)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("read authorization marker: %w", err)
	}
	marker, err := ParseAuthorizationMarker(markerContents)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	if err := marker.Validate(); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("validate authorization marker: %w", err)
	}
	if err := marker.VerifyFreshness(executor.now(), executor.maxMarkerAge, executor.clockSkew); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	if marker.Version != filepath.Base(marker.Version) || strings.ContainsAny(marker.Version, "/\\") {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("authorization marker version is not a safe path segment")
	}

	stagedDir := filepath.Join(executor.stagingDir, stagedVersionsDir, marker.Version)
	info, err := os.Lstat(stagedDir)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("inspect staged bundle: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("staged bundle directory is a symlink")
	}
	if !info.IsDir() {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("staged bundle path is not a directory")
	}

	stagedMarkerContents, err := readBoundedFile(filepath.Join(stagedDir, StagedMarkerName), executor.maxManifestBytes, executor.readFile)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("read staged marker: %w", err)
	}
	var stagedMarker StagedMarker
	if err := json.Unmarshal(stagedMarkerContents, &stagedMarker); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("decode staged marker: %w", err)
	}
	if stagedMarker.SchemaVersion != stagedMarkerSchemaVersion {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("staged marker schema_version must be %d", stagedMarkerSchemaVersion)
	}
	if stagedMarker.Version != marker.Version {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("staged marker version does not match the authorization marker")
	}
	if stagedMarker.ManifestHash != marker.ManifestHash {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("staged marker manifest hash does not match the authorization marker")
	}

	manifestContents, err := readBoundedFile(filepath.Join(stagedDir, "release.json"), executor.maxManifestBytes, executor.readFile)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("read release manifest: %w", err)
	}
	manifest, err := ParseManifest(manifestContents)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	if manifest.Version != marker.Version {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("manifest version does not match the authorization marker")
	}
	if err := verifyDetachedSignature(manifest, stagedDir, executor.maxManifestBytes, executor.readFile); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	if err := VerifyManifest(manifest, executor.publicKey); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("verify manifest: %w", err)
	}
	computedHash, err := manifestHash(manifest)
	if err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, err
	}
	if computedHash != marker.ManifestHash {
		return AuthorizationMarker{}, VerifiedBundle{}, errors.New("manifest hash does not match the authorization marker")
	}
	if err := VerifyBundle(manifest, stagedDir, executor.limits.MaxFileBytes); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("verify bundle: %w", err)
	}
	if err := ValidateStagedBundleDirectory(stagedDir, executor.limits); err != nil {
		return AuthorizationMarker{}, VerifiedBundle{}, fmt.Errorf("validate staged bundle: %w", err)
	}
	return marker, VerifiedBundle{
		Version:      manifest.Version,
		Path:         stagedDir,
		Manifest:     manifest,
		ManifestHash: computedHash,
		Artifacts:    manifest.Artifacts,
	}, nil
}

// Execute re-verifies the marker and bundle, then dispatches the requested
// operation. The apply and rollback procedures are owned by UPD-031 and
// UPD-034; until they land, Execute returns the verified bundle together with
// ErrApplyNotImplemented or ErrRollbackNotImplemented.
func (executor *Executor) Execute(ctx context.Context) (VerifiedBundle, error) {
	marker, verified, err := executor.Verify(ctx)
	if err != nil {
		return VerifiedBundle{}, err
	}
	switch marker.Operation {
	case OperationApply:
		return verified, ErrApplyNotImplemented
	case OperationRollback:
		return verified, ErrRollbackNotImplemented
	default:
		return VerifiedBundle{}, fmt.Errorf("unsupported operation %q", marker.Operation)
	}
}

// verifyDetachedSignature checks that release.json.sig, when present, matches
// the signature embedded in release.json.
func verifyDetachedSignature(manifest Manifest, stagedDir string, maxBytes int64, readFile func(string) ([]byte, error)) error {
	contents, err := readBoundedFile(filepath.Join(stagedDir, "release.json.sig"), maxBytes, readFile)
	switch {
	case err == nil:
		detached := strings.TrimSpace(string(contents))
		if manifest.Signature != detached {
			return errors.New("release.json and release.json.sig signatures differ")
		}
		return nil
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("read detached signature: %w", err)
	}
}

// readBoundedFile reads a file and rejects it when it exceeds maxBytes.
//
// It checks the on-disk size before reading so an oversized file is not loaded
// into memory, then re-checks the bytes actually read to close the race.
func readBoundedFile(path string, maxBytes int64, readFile func(string) ([]byte, error)) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("file size bound must be positive")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds the size bound", path)
	}
	contents, err := readFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(contents)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds the size bound", path)
	}
	return contents, nil
}
