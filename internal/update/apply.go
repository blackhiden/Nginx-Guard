package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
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
	// ErrApplyNotImplemented reports that no apply procedure is configured.
	ErrApplyNotImplemented = errors.New("apply procedure is not implemented")
	// ErrRollbackNotImplemented reports that no rollback procedure is configured.
	ErrRollbackNotImplemented = errors.New("rollback procedure is not implemented")
	// ErrNoPreviousVersion reports that no previous version is available to restore.
	ErrNoPreviousVersion = errors.New("no previous version is available to roll back to")
)

const (
	// DaemonUnit is the systemd unit that runs the privileged daemon.
	DaemonUnit = "nginx-guardd.service"
	// WebUnit is the systemd unit that runs the unprivileged WebUI.
	WebUnit = "nginx-guard-web.service"
	// ResultFileName is the bounded result file written after an apply attempt.
	ResultFileName = "result.json"
	// ApplyResultSchemaVersion is the supported apply result schema version.
	ApplyResultSchemaVersion = 1
	// ApplyStateApplied reports a successful apply.
	ApplyStateApplied = "applied"
	// ApplyStateFailed reports a failed apply that was restored.
	ApplyStateFailed = "failed"
	// ApplyStateRolledBack reports a successful rollback to the previous version.
	ApplyStateRolledBack = "rolled_back"
	// maxPrunedVersions bounds how many version directories retention removes per root.
	maxPrunedVersions = 16
	// currentLinkName is the atomic version pointer inside the install layout.
	currentLinkName = "current"
	// versionsDirName holds the versioned install directories.
	versionsDirName = "versions"
	// DefaultBinDir is the versioned binary install root.
	DefaultBinDir = "/usr/libexec/nginx-guard"
	// DefaultAssetDir is the versioned WebUI asset install root.
	DefaultAssetDir = "/usr/share/nginx-guard/web"
	// DefaultUnitDir is the systemd unit directory.
	DefaultUnitDir = "/etc/systemd/system"
	// DefaultDatabasePath is the daemon SQLite database.
	DefaultDatabasePath = "/var/lib/nginx-guard/guard.db"
	// DefaultBackupDir is the documented database backup directory.
	DefaultBackupDir = "/var/backups/nginx-guard"
	// DefaultReadinessURL is the loopback readiness endpoint.
	DefaultReadinessURL = "http://127.0.0.1:9817/readyz"
	// DefaultReadinessTimeout bounds the readiness gate.
	DefaultReadinessTimeout = 60 * time.Second
	// DefaultReadinessPollInterval is the readiness poll interval.
	DefaultReadinessPollInterval = 500 * time.Millisecond
)

// ApplyResult is the bounded result file written after an apply attempt.
//
// It records only the operation, versions, state, and a short detail. It never
// contains filesystem paths, artifact bytes, or credentials.
type ApplyResult struct {
	SchemaVersion   int    `json:"schema_version"`
	Operation       string `json:"operation"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previous_version,omitempty"`
	State           string `json:"state"`
	Detail          string `json:"detail,omitempty"`
	CompletedAt     string `json:"completed_at"`
}

// ServiceManager runs the fixed service-management commands used by apply.
//
// Implementations must run fixed commands with fixed arguments and must never
// accept operator-supplied command fragments.
type ServiceManager interface {
	Stop(ctx context.Context, unit string) error
	Start(ctx context.Context, unit string) error
	DaemonReload(ctx context.Context) error
}

// ReadinessChecker reports whether the daemon is ready to serve.
type ReadinessChecker interface {
	Ready(ctx context.Context) (bool, error)
}

// ApplyOptions configures the privileged apply procedure.
type ApplyOptions struct {
	// BinDir is the versioned binary install root.
	BinDir string
	// AssetDir is the versioned WebUI asset install root.
	AssetDir string
	// UnitDir is the systemd unit directory.
	UnitDir string
	// DatabasePath is the daemon SQLite database.
	DatabasePath string
	// BackupDir is the documented database backup directory.
	BackupDir string
	// ResultPath is the bounded result file written after an apply attempt.
	ResultPath string
	// Services runs the fixed service-management commands.
	Services ServiceManager
	// Readiness reports daemon readiness.
	Readiness ReadinessChecker
	// ReadinessTimeout bounds the readiness gate; zero uses the default.
	ReadinessTimeout time.Duration
	// PollInterval is the readiness poll interval; zero uses the default.
	PollInterval time.Duration
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
}

// Applier applies a verified staged bundle with backup, swap, restart, and
// health gating. It never flushes firewall state and never opens SQLite.
type Applier struct {
	binDir           string
	assetDir         string
	unitDir          string
	databasePath     string
	backupDir        string
	resultPath       string
	services         ServiceManager
	readiness        ReadinessChecker
	readinessTimeout time.Duration
	pollInterval     time.Duration
	now              func() time.Time
}

// NewApplier validates the options and returns an Applier.
func NewApplier(options ApplyOptions) (*Applier, error) {
	if options.BinDir == "" || !filepath.IsAbs(options.BinDir) {
		return nil, errors.New("binary install directory must be an absolute path")
	}
	if options.AssetDir == "" || !filepath.IsAbs(options.AssetDir) {
		return nil, errors.New("asset install directory must be an absolute path")
	}
	if options.UnitDir == "" || !filepath.IsAbs(options.UnitDir) {
		return nil, errors.New("systemd unit directory must be an absolute path")
	}
	if options.DatabasePath == "" || !filepath.IsAbs(options.DatabasePath) {
		return nil, errors.New("database path must be an absolute path")
	}
	if options.BackupDir == "" || !filepath.IsAbs(options.BackupDir) {
		return nil, errors.New("backup directory must be an absolute path")
	}
	if options.ResultPath == "" || !filepath.IsAbs(options.ResultPath) {
		return nil, errors.New("result path must be an absolute path")
	}
	if options.Services == nil {
		return nil, errors.New("apply procedure requires a service manager")
	}
	if options.Readiness == nil {
		return nil, errors.New("apply procedure requires a readiness checker")
	}
	if options.ReadinessTimeout <= 0 {
		options.ReadinessTimeout = DefaultReadinessTimeout
	}
	if options.PollInterval <= 0 {
		options.PollInterval = DefaultReadinessPollInterval
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Applier{
		binDir:           filepath.Clean(options.BinDir),
		assetDir:         filepath.Clean(options.AssetDir),
		unitDir:          filepath.Clean(options.UnitDir),
		databasePath:     filepath.Clean(options.DatabasePath),
		backupDir:        filepath.Clean(options.BackupDir),
		resultPath:       filepath.Clean(options.ResultPath),
		services:         options.Services,
		readiness:        options.Readiness,
		readinessTimeout: options.ReadinessTimeout,
		pollInterval:     options.PollInterval,
		now:              options.Now,
	}, nil
}

// Apply installs a verified staged bundle with backup, swap, restart, and
// health gating. On any failure it restores the previous version and restarts
// the services. It is idempotent: applying the already-current version is a
// no-op success. It never flushes firewall state.
func (applier *Applier) Apply(ctx context.Context, bundle VerifiedBundle) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	if bundle.Version == "" || bundle.Path == "" {
		return ApplyResult{}, errors.New("verified bundle is incomplete")
	}
	previous, err := applier.currentVersion()
	if err != nil {
		return ApplyResult{}, err
	}
	if previous == bundle.Version {
		result := applier.result(OperationApply, bundle.Version, previous, ApplyStateApplied, "already current")
		if err := applier.writeResult(result); err != nil {
			return result, err
		}
		return result, nil
	}

	// Stop the WebUI first, then the daemon, so the database is quiescent
	// before the documented backup procedure runs.
	if err := applier.services.Stop(ctx, WebUnit); err != nil {
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("stop WebUI: %w", err))
	}
	if err := applier.services.Stop(ctx, DaemonUnit); err != nil {
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("stop daemon: %w", err))
	}

	backup, err := applier.backup(previous)
	if err != nil {
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("back up current state: %w", err))
	}
	if err := applier.install(bundle); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("install bundle: %w", err))
	}
	if err := applier.installUnits(bundle); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("install units: %w", err))
	}
	// Re-verify the installed files against the signed manifest before the
	// symlink flip and daemon-reload. The staging directory is writable by the
	// daemon, so a compromised daemon could swap a staged file after the
	// helper's initial verification. The installed files live in root-owned
	// directories, so verifying them here closes that TOCTOU window.
	if err := applier.verifyInstalledBundle(bundle); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("verify installed bundle: %w", err))
	}
	if err := applier.flip(bundle.Version); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("swap version: %w", err))
	}
	if err := applier.services.DaemonReload(ctx); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("reload systemd: %w", err))
	}
	if err := applier.services.Start(ctx, DaemonUnit); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("start daemon: %w", err))
	}
	if err := applier.waitReady(ctx); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("readiness gate: %w", err))
	}
	if err := applier.services.Start(ctx, WebUnit); err != nil {
		applier.restore(backup)
		return applier.fail(ctx, bundle.Version, previous, fmt.Errorf("start WebUI: %w", err))
	}

	// Retention keeps the current and one previous version. It runs only after
	// the new version is confirmed ready and the WebUI is running.
	applier.pruneVersions(bundle.Version, previous)
	result := applier.result(OperationApply, bundle.Version, previous, ApplyStateApplied, "")
	if err := applier.writeResult(result); err != nil {
		return result, err
	}
	return result, nil
}

// Rollback restores the immediately previous versioned install and restarts the
// services. It is the inverse of Apply: it flips the current symlinks back to
// the previous version, restarts the daemon, waits for readiness, then starts
// the WebUI. On any failure it restores the version it rolled back from and
// restarts the services. It never flushes firewall state and never opens SQLite.
//
// The verified bundle names the currently installed version (the version being
// rolled back from). The helper determines the previous version from the
// versioned install layout, so the daemon never supplies a filesystem path.
func (applier *Applier) Rollback(ctx context.Context, bundle VerifiedBundle) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	if bundle.Version == "" {
		return ApplyResult{}, errors.New("verified bundle is incomplete")
	}
	current, err := applier.currentVersion()
	if err != nil {
		return ApplyResult{}, err
	}
	if current == "" {
		return ApplyResult{}, errors.New("no current version is installed")
	}
	if current != bundle.Version {
		return ApplyResult{}, fmt.Errorf("current version %q does not match the authorized rollback version %q", current, bundle.Version)
	}
	previous, err := applier.previousVersion(current)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := applier.verifyInstalled(previous); err != nil {
		return ApplyResult{}, err
	}

	// Stop the WebUI first, then the daemon, so the database is quiescent
	// before the documented backup procedure runs.
	if err := applier.services.Stop(ctx, WebUnit); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("stop WebUI: %w", err))
	}
	if err := applier.services.Stop(ctx, DaemonUnit); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("stop daemon: %w", err))
	}
	if _, err := applier.backup(current); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("back up current state: %w", err))
	}
	if err := applier.flip(previous); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("swap version: %w", err))
	}
	if err := applier.services.Start(ctx, DaemonUnit); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("start daemon: %w", err))
	}
	if err := applier.waitReady(ctx); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("readiness gate: %w", err))
	}
	if err := applier.services.Start(ctx, WebUnit); err != nil {
		return applier.failRollback(ctx, previous, current, fmt.Errorf("start WebUI: %w", err))
	}

	// Retention keeps the restored version and the version it replaced.
	applier.pruneVersions(previous, current)
	result := applier.result(OperationRollback, previous, current, ApplyStateRolledBack, "")
	if err := applier.writeResult(result); err != nil {
		return result, err
	}
	return result, nil
}

// failRollback restores the version the rollback started from, restarts the
// services, and writes a failed result. It returns the result with the cause.
func (applier *Applier) failRollback(ctx context.Context, restored, rolledBackFrom string, cause error) (ApplyResult, error) {
	_ = applier.flip(rolledBackFrom)
	applier.restoreServices(ctx)
	result := applier.result(OperationRollback, restored, rolledBackFrom, ApplyStateFailed, cause.Error())
	if err := applier.writeResult(result); err != nil {
		return result, errors.Join(cause, err)
	}
	return result, cause
}

// previousVersion returns the highest installed version below current, or the
// highest remaining version when no lower version exists. It never returns the
// current version and never returns an unsafe path segment.
func (applier *Applier) previousVersion(current string) (string, error) {
	versions, err := applier.installedVersions()
	if err != nil {
		return "", err
	}
	currentParsed, err := ParseVersion(current)
	if err != nil {
		return "", fmt.Errorf("parse current version: %w", err)
	}
	var best string
	var bestParsed Version
	for _, candidate := range versions {
		if candidate == current {
			continue
		}
		parsed, parseErr := ParseVersion(candidate)
		if parseErr != nil {
			continue
		}
		if best == "" {
			best, bestParsed = candidate, parsed
			continue
		}
		candidateBelow := CompareVersions(parsed, currentParsed) < 0
		bestBelow := CompareVersions(bestParsed, currentParsed) < 0
		switch {
		case candidateBelow && !bestBelow:
			best, bestParsed = candidate, parsed
		case candidateBelow == bestBelow && CompareVersions(parsed, bestParsed) > 0:
			best, bestParsed = candidate, parsed
		}
	}
	if best == "" {
		return "", ErrNoPreviousVersion
	}
	return best, nil
}

// installedVersions lists the safe version directory names under the binary
// install root. It ignores non-directories and unsafe names.
func (applier *Applier) installedVersions() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(applier.binDir, versionsDirName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list installed versions: %w", err)
	}
	versions := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !validVersion(name) {
			continue
		}
		versions = append(versions, name)
	}
	return versions, nil
}

// verifyInstalled checks that a version directory contains the required
// binaries and that the matching asset directory contains the WebUI entry point.
func (applier *Applier) verifyInstalled(version string) error {
	if !validVersion(version) || filepath.Base(version) != version {
		return errors.New("installed version is not a safe version segment")
	}
	binVersion := filepath.Join(applier.binDir, versionsDirName, version)
	for _, name := range []string{"nginx-guard", "nginx-guardd", "nginx-guard-web"} {
		info, err := os.Stat(filepath.Join(binVersion, name))
		if err != nil {
			return fmt.Errorf("installed version %q is missing %s: %w", version, name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("installed version %q has a non-regular %s", version, name)
		}
	}
	assetVersion := filepath.Join(applier.assetDir, versionsDirName, version)
	info, err := os.Stat(filepath.Join(assetVersion, "index.html"))
	if err != nil {
		return fmt.Errorf("installed version %q is missing WebUI assets: %w", version, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("installed version %q has a non-regular WebUI entry point", version)
	}
	return nil
}

// pruneVersions removes version directories that are neither the current nor
// the previous version. It only removes safe version directories under the
// binary, asset, and staging roots and never follows symlinks. It is bounded
// and ignores individual removal errors so a successful apply or rollback is
// not reported as failed because retention could not remove an old directory.
func (applier *Applier) pruneVersions(keep ...string) {
	keepSet := make(map[string]struct{}, len(keep))
	for _, version := range keep {
		if validVersion(version) {
			keepSet[version] = struct{}{}
		}
	}
	stagingRoot := filepath.Dir(applier.resultPath)
	for _, root := range []string{applier.binDir, applier.assetDir, stagingRoot} {
		applier.pruneVersionRoot(root, keepSet)
	}
}

// pruneVersionRoot removes unkept version directories under one root.
func (applier *Applier) pruneVersionRoot(root string, keep map[string]struct{}) {
	versionsRoot := filepath.Join(root, versionsDirName)
	entries, err := os.ReadDir(versionsRoot)
	if err != nil {
		return
	}
	pruned := 0
	for _, entry := range entries {
		if pruned >= maxPrunedVersions {
			return
		}
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !validVersion(name) {
			continue
		}
		if _, ok := keep[name]; ok {
			continue
		}
		if err := os.RemoveAll(filepath.Join(versionsRoot, name)); err == nil {
			pruned++
		}
	}
}

// fail restores the previous version, restarts the services, and writes a
// failed result. It returns the result together with the original error.
func (applier *Applier) fail(ctx context.Context, version, previous string, cause error) (ApplyResult, error) {
	applier.restoreServices(ctx)
	result := applier.result(OperationApply, version, previous, ApplyStateFailed, cause.Error())
	if err := applier.writeResult(result); err != nil {
		return result, errors.Join(cause, err)
	}
	return result, cause
}

// restoreServices restarts the daemon and then the WebUI after a restore.
// It stops first so a daemon already running the failed version is replaced
// with the restored version.
func (applier *Applier) restoreServices(ctx context.Context) {
	_ = applier.services.Stop(ctx, WebUnit)
	_ = applier.services.Stop(ctx, DaemonUnit)
	_ = applier.services.Start(ctx, DaemonUnit)
	_ = applier.services.Start(ctx, WebUnit)
}

// waitReady polls the readiness endpoint until it reports ready or the bounded
// timeout expires.
func (applier *Applier) waitReady(ctx context.Context) error {
	deadline := applier.now().Add(applier.readinessTimeout)
	for {
		ready, err := applier.readiness.Ready(ctx)
		if err == nil && ready {
			return nil
		}
		if applier.now().After(deadline) {
			if err != nil {
				return fmt.Errorf("daemon did not become ready: %w", err)
			}
			return errors.New("daemon did not become ready before the timeout")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(applier.pollInterval):
		}
	}
}

// result builds a bounded apply result.
func (applier *Applier) result(operation, version, previous, state, detail string) ApplyResult {
	return ApplyResult{
		SchemaVersion:   ApplyResultSchemaVersion,
		Operation:       operation,
		Version:         version,
		PreviousVersion: previous,
		State:           state,
		Detail:          detail,
		CompletedAt:     applier.now().UTC().Format(time.RFC3339),
	}
}

// writeResult writes the bounded result file atomically.
func (applier *Applier) writeResult(result ApplyResult) error {
	contents, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("encode apply result: %w", err)
	}
	contents = append(contents, '\n')
	if err := os.MkdirAll(filepath.Dir(applier.resultPath), 0o750); err != nil {
		return fmt.Errorf("create result directory: %w", err)
	}
	temp := applier.resultPath + ".tmp"
	if err := os.WriteFile(temp, contents, 0o600); err != nil {
		return fmt.Errorf("write apply result: %w", err)
	}
	// The unprivileged daemon reads the result on its next start, so the file
	// must be readable despite the helper's restrictive umask. The result
	// contains no secrets: only the operation, versions, state, and detail.
	if err := os.Chmod(temp, 0o644); err != nil {
		os.Remove(temp)
		return fmt.Errorf("make apply result readable: %w", err)
	}
	if err := os.Rename(temp, applier.resultPath); err != nil {
		os.Remove(temp)
		return fmt.Errorf("commit apply result: %w", err)
	}
	return nil
}

// currentVersion returns the version the current symlink points at, or an
// empty string when the install layout is not versioned yet.
func (applier *Applier) currentVersion() (string, error) {
	linkPath := filepath.Join(applier.binDir, currentLinkName)
	target, err := os.Readlink(linkPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read current version link: %w", err)
	}
	version := filepath.Base(target)
	if version == "" || version == "." || version == ".." || strings.ContainsAny(version, "/\\") {
		return "", errors.New("current version link is not a safe version segment")
	}
	return version, nil
}

// backupState records what is needed to restore the previous install.
type backupState struct {
	dir             string
	previousVersion string
	versioned       bool
}

// backup copies the database and its sidecars, and snapshots a flat install
// layout. The daemon must already be stopped so the database is consistent.
func (applier *Applier) backup(previous string) (backupState, error) {
	timestamp := applier.now().UTC().Format("20060102T150405Z")
	dir := filepath.Join(applier.backupDir, timestamp)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return backupState{}, fmt.Errorf("create backup directory: %w", err)
	}
	state := backupState{dir: dir, previousVersion: previous, versioned: previous != ""}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		source := applier.databasePath + suffix
		if _, err := os.Stat(source); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return backupState{}, fmt.Errorf("inspect database file: %w", err)
		}
		if err := copyFile(source, filepath.Join(dir, filepath.Base(source)), 0o600); err != nil {
			return backupState{}, fmt.Errorf("back up database: %w", err)
		}
	}
	if !state.versioned {
		if err := copyTree(applier.binDir, filepath.Join(dir, "bin"), 0o755); err != nil {
			return backupState{}, fmt.Errorf("back up binaries: %w", err)
		}
		if err := copyTree(applier.assetDir, filepath.Join(dir, "web"), 0o644); err != nil {
			return backupState{}, fmt.Errorf("back up assets: %w", err)
		}
	}
	return state, nil
}

// restore returns the install layout to the previous version.
func (applier *Applier) restore(backup backupState) {
	if backup.versioned {
		_ = applier.flip(backup.previousVersion)
		return
	}
	_ = os.Remove(filepath.Join(applier.binDir, currentLinkName))
	_ = os.Remove(filepath.Join(applier.assetDir, currentLinkName))
	_ = copyTree(filepath.Join(backup.dir, "bin"), applier.binDir, 0o755)
	_ = copyTree(filepath.Join(backup.dir, "web"), applier.assetDir, 0o644)
}

// install copies the verified bundle into the versioned install layout.
func (applier *Applier) install(bundle VerifiedBundle) error {
	binVersionDir := filepath.Join(applier.binDir, versionsDirName, bundle.Version)
	assetVersionDir := filepath.Join(applier.assetDir, versionsDirName, bundle.Version)
	if err := os.MkdirAll(binVersionDir, 0o755); err != nil {
		return fmt.Errorf("create binary version directory: %w", err)
	}
	if err := os.MkdirAll(assetVersionDir, 0o755); err != nil {
		return fmt.Errorf("create asset version directory: %w", err)
	}
	if err := copyTree(filepath.Join(bundle.Path, "bin"), binVersionDir, 0o755); err != nil {
		return fmt.Errorf("install binaries: %w", err)
	}
	if err := copyTree(filepath.Join(bundle.Path, "web"), assetVersionDir, 0o644); err != nil {
		return fmt.Errorf("install assets: %w", err)
	}
	return nil
}

// flip atomically points the current symlinks at the target version.
func (applier *Applier) flip(version string) error {
	if err := flipSymlink(filepath.Join(applier.binDir, currentLinkName), filepath.Join(versionsDirName, version)); err != nil {
		return fmt.Errorf("swap binary version: %w", err)
	}
	if err := flipSymlink(filepath.Join(applier.assetDir, currentLinkName), filepath.Join(versionsDirName, version)); err != nil {
		return fmt.Errorf("swap asset version: %w", err)
	}
	return nil
}

// installUnits copies the bundle's systemd units when they are present.
func (applier *Applier) installUnits(bundle VerifiedBundle) error {
	for _, name := range []string{DaemonUnit, WebUnit} {
		source := filepath.Join(bundle.Path, name)
		if _, err := os.Stat(source); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect unit %s: %w", name, err)
		}
		if err := copyFile(source, filepath.Join(applier.unitDir, name), 0o644); err != nil {
			return fmt.Errorf("install unit %s: %w", name, err)
		}
	}
	return nil
}

// verifyInstalledBundle re-verifies the installed binaries, WebUI assets, and
// systemd units against the signed manifest.
//
// The helper verifies the staged bundle before the apply procedure runs, but the
// staging directory is writable by the daemon. A compromised daemon could swap a
// staged file after that verification and before the copy. The installed files
// live in root-owned directories, so verifying them after the copy and before
// the symlink flip and daemon-reload proves the running version matches the
// signed manifest and closes that TOCTOU window.
func (applier *Applier) verifyInstalledBundle(bundle VerifiedBundle) error {
	maxBytes := bundle.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	binVersionDir := filepath.Join(applier.binDir, versionsDirName, bundle.Version)
	assetVersionDir := filepath.Join(applier.assetDir, versionsDirName, bundle.Version)
	for _, artifact := range bundle.Manifest.Artifacts {
		var installed string
		switch {
		case strings.HasPrefix(artifact.Name, "bin/"):
			installed = filepath.Join(binVersionDir, filepath.FromSlash(strings.TrimPrefix(artifact.Name, "bin/")))
		case strings.HasPrefix(artifact.Name, "web/"):
			installed = filepath.Join(assetVersionDir, filepath.FromSlash(strings.TrimPrefix(artifact.Name, "web/")))
		case artifact.Name == DaemonUnit || artifact.Name == WebUnit:
			installed = filepath.Join(applier.unitDir, artifact.Name)
		default:
			// The applier does not install configuration templates, tmpfiles,
			// or release metadata into the versioned layout.
			continue
		}
		if err := VerifyArtifactFile(installed, artifact, maxBytes); err != nil {
			return fmt.Errorf("verify installed %q: %w", artifact.Name, err)
		}
	}
	return nil
}

// copyTree copies a directory tree, refusing symlinks and preserving modes.
func copyTree(src, dst string, mode os.FileMode) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%q is not a directory", src)
	}
	return filepath.WalkDir(src, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(src, current)
		if err != nil {
			return err
		}
		if relative == "." {
			return os.MkdirAll(dst, 0o755)
		}
		target := filepath.Join(dst, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to copy symlink %q", current)
		}
		return copyFile(current, target, mode)
	})
}

// copyFile copies a regular file atomically with the requested mode.
func copyFile(src, dst string, mode os.FileMode) error {
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer source.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	temp := dst + ".tmp"
	target, err := os.OpenFile(temp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		os.Remove(temp)
		return err
	}
	if err := target.Close(); err != nil {
		os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, dst); err != nil {
		os.Remove(temp)
		return err
	}
	return nil
}

// flipSymlink atomically replaces linkPath with a symlink to target.
func flipSymlink(linkPath, target string) error {
	temp := linkPath + ".tmp"
	if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(target, temp); err != nil {
		return err
	}
	if err := os.Rename(temp, linkPath); err != nil {
		os.Remove(temp)
		return err
	}
	return nil
}

// ExecServiceManager runs systemctl with fixed arguments. It never invokes a
// shell and never accepts operator-supplied command fragments.
type ExecServiceManager struct{}

// Stop stops a unit.
func (ExecServiceManager) Stop(ctx context.Context, unit string) error {
	return runSystemctl(ctx, "stop", unit)
}

// Start starts a unit.
func (ExecServiceManager) Start(ctx context.Context, unit string) error {
	return runSystemctl(ctx, "start", unit)
}

// DaemonReload reloads the systemd manager configuration.
func (ExecServiceManager) DaemonReload(ctx context.Context) error {
	return runSystemctl(ctx, "daemon-reload")
}

func runSystemctl(ctx context.Context, args ...string) error {
	command := exec.CommandContext(ctx, "systemctl", args...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

// HTTPReadiness polls a readiness endpoint over HTTP.
type HTTPReadiness struct {
	URL    string
	Client *http.Client
}

// Ready reports whether the readiness endpoint returns HTTP 200.
func (checker HTTPReadiness) Ready(ctx context.Context) (bool, error) {
	client := checker.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checker.URL, nil)
	if err != nil {
		return false, err
	}
	response, err := client.Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode == http.StatusOK, nil
}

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
	if marker.Operation != OperationApply && marker.Operation != OperationRollback && marker.Operation != OperationSourceApply {
		validationErrors = append(validationErrors, fmt.Errorf("operation must be %q, %q, or %q", OperationApply, OperationRollback, OperationSourceApply))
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
	// MaxFileBytes bounds a single installed file when re-verifying the
	// installed layout. Zero uses DefaultMaxFileBytes.
	MaxFileBytes int64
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
	// Applier runs the apply procedure after verification. When nil, Execute
	// returns ErrApplyNotImplemented for an apply request.
	Applier *Applier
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
	applier          *Applier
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
		applier:          options.Applier,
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

	if marker.Operation == OperationSourceApply {
		verified, err := VerifySourceStagedBundle(stagedDir, executor.limits)
		if err != nil {
			return AuthorizationMarker{}, VerifiedBundle{}, err
		}
		if verified.Version != marker.Version {
			return AuthorizationMarker{}, VerifiedBundle{}, errors.New("source-build manifest version does not match the authorization marker")
		}
		if verified.ManifestHash != marker.ManifestHash {
			return AuthorizationMarker{}, VerifiedBundle{}, errors.New("source-build manifest hash does not match the authorization marker")
		}
		return marker, verified, nil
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
		MaxFileBytes: executor.limits.MaxFileBytes,
	}, nil
}

// Execute re-verifies the marker and bundle, then dispatches the requested
// operation. An apply request runs the configured Applier; without one it
// returns ErrApplyNotImplemented. A rollback request runs the configured
// Applier's rollback procedure; without one it returns ErrRollbackNotImplemented.
func (executor *Executor) Execute(ctx context.Context) (VerifiedBundle, error) {
	marker, verified, err := executor.Verify(ctx)
	if err != nil {
		return VerifiedBundle{}, err
	}
	switch marker.Operation {
	case OperationApply, OperationSourceApply:
		if executor.applier == nil {
			return verified, ErrApplyNotImplemented
		}
		if _, err := executor.applier.Apply(ctx, verified); err != nil {
			return verified, err
		}
		return verified, nil
	case OperationRollback:
		if executor.applier == nil {
			return verified, ErrRollbackNotImplemented
		}
		if _, err := executor.applier.Rollback(ctx, verified); err != nil {
			return verified, err
		}
		return verified, nil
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

// readBoundedFile reads a regular file and rejects it when it exceeds maxBytes.
//
// It checks the on-disk size before reading so an oversized file is not loaded
// into memory, then re-checks the bytes actually read to close the race. It
// rejects symlinks and non-regular files so a swapped path cannot redirect the
// read outside the staged bundle.
func readBoundedFile(path string, maxBytes int64, readFile func(string) ([]byte, error)) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("file size bound must be positive")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q is not a regular file", path)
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
