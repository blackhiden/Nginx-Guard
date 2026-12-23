package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/build"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
	"github.com/nginx-guard/nginx-guard/internal/update"
)

const (
	// updateHistoryLimit bounds the history returned by the status view.
	updateHistoryLimit = 20
	// updateResultActor identifies the privileged helper that wrote the result.
	updateResultActor = "update-helper"
	// updateResultOperation is the audit operation for a completed helper result.
	updateResultOperation = "update.result"
	// maxUpdateResultBytes bounds the helper result file.
	maxUpdateResultBytes = 64 << 10
	// maxUpdateResultDetail bounds the stored result detail.
	maxUpdateResultDetail = 512
	// autoUpdateTimeout bounds one automatic check, download, stage, and apply authorization.
	autoUpdateTimeout = 15 * time.Minute
)

// ErrUpdateDisabled indicates the opt-in update feature is not enabled.
var ErrUpdateDisabled = errors.New("the update feature is disabled")

// ErrUpdateNotStaged indicates no verified bundle is staged for apply.
var ErrUpdateNotStaged = errors.New("no verified update bundle is staged")

// ErrUpdateNotApplied indicates no applied update is available to roll back.
var ErrUpdateNotApplied = errors.New("no applied update is available to roll back")

// ErrUpdateConfirmationRequired indicates the apply request lacked explicit confirmation.
var ErrUpdateConfirmationRequired = errors.New("explicit apply confirmation is required")

// ErrUpdateNotAvailable indicates the manifest does not offer a newer release.
var ErrUpdateNotAvailable = errors.New("no newer release is available")

// ErrUpdateInProgress indicates an update operation is already running.
var ErrUpdateInProgress = errors.New("an update operation is already in progress")

// ErrSourceBuildDisabled indicates the opt-in source build update mode is not enabled.
var ErrSourceBuildDisabled = errors.New("the source build update mode is disabled")

// UpdateProgress is the bounded, non-sensitive progress view of an in-flight
// update. It is derived from the durable state or the active source build.
type UpdateProgress struct {
	Stage     string    `json:"stage"`
	Percent   int       `json:"percent"`
	Message   string    `json:"message,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UpdateStatus is the transport-safe update lifecycle view. It never exposes
// the manifest URL, the staging path, or raw artifact bytes. LastError is
// sanitized before it leaves the daemon and LastErrorCode is a stable,
// non-sensitive code derived from it.
type UpdateStatus struct {
	Enabled              bool                `json:"enabled"`
	OnlineAvailable      bool                `json:"online_available"`
	SourceBuildAvailable bool                `json:"source_build_available"`
	State                string              `json:"state"`
	CurrentVersion       string              `json:"current_version"`
	StagedVersion        string              `json:"staged_version,omitempty"`
	Channel              string              `json:"channel"`
	LastCheckAt          *time.Time          `json:"last_check_at,omitempty"`
	LastError            string              `json:"last_error,omitempty"`
	LastErrorCode        string              `json:"last_error_code,omitempty"`
	Progress             *UpdateProgress     `json:"progress,omitempty"`
	UpdatedAt            time.Time           `json:"updated_at"`
	History              []UpdateHistoryView `json:"history,omitempty"`
}

// UpdateHistoryView is the transport-safe view of one append-only update
// lifecycle record. It never exposes filesystem paths or artifact bytes.
type UpdateHistoryView struct {
	ID          string    `json:"id"`
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	State       string    `json:"state"`
	Actor       string    `json:"actor"`
	OccurredAt  time.Time `json:"occurred_at"`
	Detail      string    `json:"detail,omitempty"`
}

// UpdateAvailability is the transport-safe result of an update check.
type UpdateAvailability struct {
	Status          string    `json:"status"`
	Reason          string    `json:"reason"`
	CurrentVersion  string    `json:"current_version"`
	ManifestVersion string    `json:"manifest_version,omitempty"`
	Channel         string    `json:"channel"`
	PinnedVersion   string    `json:"pinned_version,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Detail          string    `json:"detail,omitempty"`
}

// UpdateDownloadResult is the transport-safe result of a verified staging.
type UpdateDownloadResult struct {
	State        string    `json:"state"`
	Version      string    `json:"version"`
	ManifestHash string    `json:"manifest_hash"`
	StagedAt     time.Time `json:"staged_at"`
}

// UpdateApplyResult is the transport-safe result of an authorized apply request.
// It never exposes the staging path or the authorization marker contents.
type UpdateApplyResult struct {
	State        string    `json:"state"`
	Version      string    `json:"version"`
	ManifestHash string    `json:"manifest_hash"`
	IssuedAt     time.Time `json:"issued_at"`
}

// UpdateRollbackResult is the transport-safe result of an authorized rollback
// request. It never exposes the staging path or the authorization marker contents.
type UpdateRollbackResult struct {
	State        string    `json:"state"`
	Version      string    `json:"version"`
	ManifestHash string    `json:"manifest_hash"`
	IssuedAt     time.Time `json:"issued_at"`
}

// UpdateAutoResult is the transport-safe result of an automatic update request.
type UpdateAutoResult struct {
	State string `json:"state"`
}

// UpdateService exposes the bounded update lifecycle through the control API.
type UpdateService struct {
	configuration config.UpdateConfig
	checker       *update.Checker
	stager        *update.Stager
	sourceBuilder *update.SourceBuilder
	repository    store.UpdateRepository
	audit         store.AuditWriter
	now           func() time.Time
	autoMu        sync.Mutex
	autoRunning   bool
	progressMu    sync.Mutex
	progress      *UpdateProgress
}

// NewUpdateService binds the update domain to durable state and audit.
func NewUpdateService(configuration config.UpdateConfig, checker *update.Checker, stager *update.Stager, sourceBuilder *update.SourceBuilder, repository store.UpdateRepository, audit store.AuditWriter) *UpdateService {
	return &UpdateService{
		configuration: configuration,
		checker:       checker,
		stager:        stager,
		sourceBuilder: sourceBuilder,
		repository:    repository,
		audit:         audit,
		now:           time.Now,
	}
}

// UpdateStatus returns the durable update lifecycle state without filesystem paths.
func (service *UpdateService) UpdateStatus(ctx context.Context) (UpdateStatus, error) {
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return UpdateStatus{}, fmt.Errorf("read update state: %w", err)
	}
	status := UpdateStatus{
		Enabled:              service.configuration.Enabled,
		OnlineAvailable:      service.checker != nil && service.stager != nil,
		SourceBuildAvailable: service.sourceBuilder != nil,
		State:                state.State,
		CurrentVersion:       state.CurrentVersion,
		StagedVersion:        state.StagedVersion,
		Channel:              service.configuration.Channel,
		LastError:            sanitizeUpdateDetail(state.LastError),
		LastErrorCode:        updateErrorCode(state.LastError),
		Progress:             service.currentProgress(state.State),
		UpdatedAt:            state.UpdatedAt,
	}
	if !state.LastCheckAt.IsZero() {
		checkedAt := state.LastCheckAt
		status.LastCheckAt = &checkedAt
	}
	records, err := service.repository.ListHistory(ctx, updateHistoryLimit)
	if err != nil {
		return UpdateStatus{}, fmt.Errorf("read update history: %w", err)
	}
	status.History = make([]UpdateHistoryView, 0, len(records))
	for _, record := range records {
		status.History = append(status.History, UpdateHistoryView{
			ID:          record.ID,
			FromVersion: record.FromVersion,
			ToVersion:   record.ToVersion,
			State:       record.State,
			Actor:       record.Actor,
			OccurredAt:  record.OccurredAt,
			Detail:      record.Detail,
		})
	}
	return status, nil
}

// Recover records the outcome of a privileged apply or rollback that completed
// while the daemon was stopped. It reads the bounded helper result file, records
// the outcome in update_history and audit_log, updates update_state, and removes
// the result file. It is idempotent across restarts: a result already recorded
// is not recorded again. It never stores the manifest URL, staging path, or
// artifact bytes.
func (service *UpdateService) Recover(ctx context.Context) error {
	if !service.configuration.Enabled || service.configuration.StagingDir == "" {
		return nil
	}
	resultPath := filepath.Join(service.configuration.StagingDir, update.ResultFileName)
	contents, err := readBoundedUpdateFile(resultPath, maxUpdateResultBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read update result: %w", err)
	}
	result, err := parseUpdateResult(contents)
	if err != nil {
		quarantineUpdateResult(resultPath)
		return err
	}
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return fmt.Errorf("read update state: %w", err)
	}
	now := service.now().UTC()
	occurredAt := updateResultCompletedAt(result, now)
	history := store.UpdateHistory{
		ID:          updateResultID(result),
		FromVersion: result.PreviousVersion,
		ToVersion:   result.Version,
		State:       result.State,
		Actor:       updateResultActor,
		OccurredAt:  occurredAt,
		Detail:      result.Detail,
	}
	auditRecord := store.AuditRecord{
		ID:         history.ID + "-audit",
		OccurredAt: occurredAt,
		Actor:      updateResultActor,
		Operation:  updateResultOperation,
		TargetType: "update",
		TargetID:   result.Version,
		Reason:     result.State,
	}
	next := state
	next.CurrentVersion = currentVersionForResult(result)
	next.State = result.State
	next.StagedVersion = ""
	next.StagedPath = ""
	next.StagedSHA256 = ""
	next.LastError = ""
	if result.State == store.UpdateStateFailed {
		next.LastError = result.Detail
	}
	next.UpdatedAt = now
	if err := service.repository.RecordResult(ctx, history, auditRecord, next); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// The result was already recorded on a previous start.
			removeUpdateResult(resultPath)
			return nil
		}
		return fmt.Errorf("record update result: %w", err)
	}
	removeUpdateResult(resultPath)
	return nil
}

// parseUpdateResult decodes and validates the bounded helper result file.
func parseUpdateResult(contents []byte) (update.ApplyResult, error) {
	var result update.ApplyResult
	if err := json.Unmarshal(contents, &result); err != nil {
		return update.ApplyResult{}, fmt.Errorf("decode update result: %w", err)
	}
	if result.SchemaVersion != update.ApplyResultSchemaVersion {
		return update.ApplyResult{}, errors.New("update result schema version is unsupported")
	}
	switch result.State {
	case store.UpdateStateApplied, store.UpdateStateFailed, store.UpdateStateRolledBack:
	default:
		return update.ApplyResult{}, fmt.Errorf("update result state %q is unsupported", result.State)
	}
	if err := validateUpdateVersion(result.Version); err != nil {
		return update.ApplyResult{}, fmt.Errorf("update result version: %w", err)
	}
	if result.PreviousVersion != "" {
		if err := validateUpdateVersion(result.PreviousVersion); err != nil {
			return update.ApplyResult{}, fmt.Errorf("update result previous version: %w", err)
		}
	}
	if len(result.Detail) > maxUpdateResultDetail {
		result.Detail = strings.ToValidUTF8(result.Detail[:maxUpdateResultDetail], "")
	}
	result.Detail = sanitizeUpdateDetail(result.Detail)
	return result, nil
}

// sanitizeUpdateDetail removes absolute filesystem paths from a helper detail so
// the durable history and status never expose a staging or install path.
func sanitizeUpdateDetail(detail string) string {
	if detail == "" {
		return ""
	}
	fields := strings.Fields(detail)
	for index, field := range fields {
		if strings.HasPrefix(strings.Trim(field, `"'`), "/") {
			fields[index] = "<path>"
		}
	}
	return strings.Join(fields, " ")
}

// updateErrorCode maps a durable last-error detail to a stable, non-sensitive
// code suitable for display. It never returns a path, a secret, or a raw
// error string. Unknown details map to a generic code so the UI can still
// render a stable badge without leaking the underlying message.
func updateErrorCode(detail string) string {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return ""
	}
	// Checker details map to their stable reason codes.
	switch trimmed {
	case "manifest source is invalid":
		return update.ReasonSourceInvalid
	case "manifest request timed out":
		return update.ReasonRequestTimeout
	case "manifest response exceeds the size bound":
		return update.ReasonResponseTooLarge
	case "manifest redirect was rejected":
		return update.ReasonRedirectRejected
	case "manifest request returned a non-success status":
		return update.ReasonHTTPStatus
	case "manifest is invalid":
		return update.ReasonManifestInvalid
	case "manifest signature is invalid":
		return update.ReasonSignatureInvalid
	case "manifest fetch failed":
		return update.ReasonFetchFailed
	case "manifest does not offer the pinned version":
		return update.ReasonPinnedVersion
	case "manifest version is older than the running version":
		return update.ReasonDowngrade
	case "manifest version could not be parsed":
		return update.ReasonManifestInvalid
	case "running version could not be parsed":
		return update.ReasonCurrentVersionInvalid
	case "running the pinned version":
		return update.ReasonPinnedVersion
	case "running the latest version":
		return update.ReasonUpToDate
	}
	// Parameterized checker details are matched by prefix.
	switch {
	case strings.HasPrefix(trimmed, "manifest channel "):
		return update.ReasonChannelMismatch
	case strings.HasPrefix(trimmed, "manifest arch "):
		return update.ReasonArchMismatch
	case strings.HasPrefix(trimmed, "running schema "):
		return update.ReasonSchemaIncompatible
	case strings.HasPrefix(trimmed, "pinned version "):
		return update.ReasonNewerAvailable
	case strings.HasPrefix(trimmed, "version "):
		return update.ReasonNewerAvailable
	}
	// Helper result details are matched by keyword. The helper never writes
	// secrets; these keywords cover the documented failure modes.
	lower := strings.ToLower(trimmed)
	switch {
	case strings.Contains(lower, "source build") || strings.Contains(lower, "git clone") || strings.Contains(lower, "pnpm") || strings.Contains(lower, "go build"):
		return "source_build_failed"
	case strings.Contains(lower, "readiness") || strings.Contains(lower, "ready"):
		return "readiness_failed"
	case strings.Contains(lower, "already current"):
		return "already_current"
	case strings.Contains(lower, "backup"):
		return "backup_failed"
	case strings.Contains(lower, "signature"):
		return update.ReasonSignatureInvalid
	case strings.Contains(lower, "checksum") || strings.Contains(lower, "hash"):
		return "checksum_mismatch"
	case strings.Contains(lower, "permission") || strings.Contains(lower, "denied"):
		return "permission_denied"
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		return update.ReasonRequestTimeout
	}
	return "update_failed"
}

// validateUpdateVersion rejects an empty, oversized, or path-like version.
func validateUpdateVersion(version string) error {
	if version == "" || len(version) > 128 {
		return errors.New("version is empty or exceeds the bound")
	}
	if strings.ContainsAny(version, "/\\") || strings.ContainsRune(version, 0) {
		return errors.New("version contains an unsafe character")
	}
	return nil
}

// updateResultCompletedAt returns the parsed completion time, or the fallback.
func updateResultCompletedAt(result update.ApplyResult, fallback time.Time) time.Time {
	if result.CompletedAt == "" {
		return fallback
	}
	parsed, err := time.Parse(time.RFC3339, result.CompletedAt)
	if err != nil {
		return fallback
	}
	return parsed.UTC()
}

// currentVersionForResult returns the version running after the result.
//
// For a successful apply or rollback the result's Version is the version now
// running. For a failed operation the previous version was restored, so the
// result's PreviousVersion is the version now running.
func currentVersionForResult(result update.ApplyResult) string {
	if result.State == store.UpdateStateApplied || result.State == store.UpdateStateRolledBack {
		return result.Version
	}
	if result.PreviousVersion != "" {
		return result.PreviousVersion
	}
	return result.Version
}

// updateResultID derives a stable identifier from the result content so a
// restart cannot record the same result twice.
func updateResultID(result update.ApplyResult) string {
	canonical, err := json.Marshal(result)
	if err != nil {
		canonical = []byte(result.Operation + "|" + result.Version + "|" + result.State + "|" + result.CompletedAt)
	}
	sum := sha256.Sum256(canonical)
	return "update-result-" + hex.EncodeToString(sum[:])
}

// removeUpdateResult removes the processed result file, ignoring a missing file.
// A removal failure is safe: the next start re-reads the file and skips the
// already-recorded result.
func removeUpdateResult(path string) {
	_ = os.Remove(path)
}

// quarantineUpdateResult renames an unreadable result file so it is not
// re-parsed on every start. It preserves the file for operator inspection.
func quarantineUpdateResult(path string) {
	_ = os.Rename(path, path+".invalid")
}

// CheckUpdate runs the bounded manifest check, persists the result, and audits it.
func (service *UpdateService) CheckUpdate(ctx context.Context, actor mitigation.Actor, requestID string) (UpdateAvailability, error) {
	if !service.configuration.Enabled || service.checker == nil {
		return UpdateAvailability{}, ErrUpdateDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateAvailability{}, err
	}
	availability := service.checker.Check(ctx)
	now := service.now().UTC()
	state := store.UpdateState{
		CurrentVersion: availability.CurrentVersion,
		State:          updateStateForAvailability(availability),
		LastCheckAt:    availability.CheckedAt,
		LastError:      availability.Detail,
		UpdatedAt:      now,
	}
	if err := service.repository.SetState(ctx, state); err != nil {
		return UpdateAvailability{}, fmt.Errorf("persist update check: %w", err)
	}
	if err := service.recordHistory(ctx, availability.CurrentVersion, availability.ManifestVersion, state.State, actor, now, availability.Reason); err != nil {
		return UpdateAvailability{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.check", availability.ManifestVersion, availability.Reason, requestID); err != nil {
		return UpdateAvailability{}, err
	}
	return UpdateAvailability{
		Status:          string(availability.Status),
		Reason:          availability.Reason,
		CurrentVersion:  availability.CurrentVersion,
		ManifestVersion: availability.ManifestVersion,
		Channel:         availability.Channel,
		PinnedVersion:   availability.PinnedVersion,
		CheckedAt:       availability.CheckedAt,
		Detail:          availability.Detail,
	}, nil
}

// DownloadUpdate verifies and stages a bundle from the supplied reader, persists
// the staged state, and audits it. It never applies an update and never returns
// the staging path or raw artifact bytes.
func (service *UpdateService) DownloadUpdate(ctx context.Context, actor mitigation.Actor, requestID string, bundle io.Reader) (UpdateDownloadResult, error) {
	if !service.configuration.Enabled || service.checker == nil || service.stager == nil {
		return UpdateDownloadResult{}, ErrUpdateDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateDownloadResult{}, err
	}
	manifest, err := service.checker.Manifest(ctx)
	if err != nil {
		return UpdateDownloadResult{}, fmt.Errorf("fetch manifest: %w", err)
	}
	staged, err := service.stager.Stage(ctx, manifest, bundle)
	if err != nil {
		return UpdateDownloadResult{}, fmt.Errorf("stage bundle: %w", err)
	}
	now := service.now().UTC()
	state := store.UpdateState{
		CurrentVersion: build.Version,
		StagedVersion:  staged.Version,
		StagedPath:     staged.Path,
		StagedSHA256:   staged.ArchiveSHA256,
		State:          store.UpdateStateStaged,
		LastCheckAt:    now,
		UpdatedAt:      now,
	}
	if err := service.repository.SetState(ctx, state); err != nil {
		return UpdateDownloadResult{}, fmt.Errorf("persist staged update: %w", err)
	}
	if err := service.recordHistory(ctx, build.Version, staged.Version, store.UpdateStateStaged, actor, now, "staged verified bundle"); err != nil {
		return UpdateDownloadResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.download", staged.Version, "staged verified bundle", requestID); err != nil {
		return UpdateDownloadResult{}, err
	}
	return UpdateDownloadResult{
		State:        store.UpdateStateStaged,
		Version:      staged.Version,
		ManifestHash: staged.ManifestHash,
		StagedAt:     staged.StagedAt,
	}, nil
}

// ApplyUpdate re-verifies the staged bundle, writes the bounded authorization
// marker the root helper trusts, and records the authorization.
//
// It requires an explicit confirmation, never executes the apply procedure, and
// never returns the staging path or the marker contents. The marker is written
// only after the durable state and audit entry are recorded.
func (service *UpdateService) ApplyUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateApplyResult, error) {
	if !service.configuration.Enabled || service.checker == nil || service.stager == nil {
		return UpdateApplyResult{}, ErrUpdateDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateApplyResult{}, err
	}
	if !confirm {
		return UpdateApplyResult{}, ErrUpdateConfirmationRequired
	}
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return UpdateApplyResult{}, fmt.Errorf("read update state: %w", err)
	}
	if state.State != store.UpdateStateStaged || state.StagedVersion == "" || state.StagedPath == "" {
		return UpdateApplyResult{}, ErrUpdateNotStaged
	}
	verified, err := service.verifyStagedBundle(state)
	if err != nil {
		return UpdateApplyResult{}, fmt.Errorf("re-verify staged bundle: %w", err)
	}
	now := service.now().UTC()
	nonce, err := newMarkerNonce()
	if err != nil {
		return UpdateApplyResult{}, err
	}
	marker := update.AuthorizationMarker{
		SchemaVersion: update.AuthorizationMarkerSchemaVersion,
		Operation:     update.OperationApply,
		Version:       verified.Version,
		ManifestHash:  verified.ManifestHash,
		Nonce:         nonce,
		IssuedAt:      now.Format(time.RFC3339),
		Actor:         actor.ID,
	}
	if err := marker.Validate(); err != nil {
		return UpdateApplyResult{}, fmt.Errorf("validate authorization marker: %w", err)
	}

	service.clearProgress()
	applying := state
	applying.State = store.UpdateStateApplying
	applying.LastError = ""
	applying.UpdatedAt = now
	if err := service.repository.SetState(ctx, applying); err != nil {
		return UpdateApplyResult{}, fmt.Errorf("persist applying update: %w", err)
	}
	revert := func() {
		state.UpdatedAt = service.now().UTC()
		_ = service.repository.SetState(ctx, state)
	}
	if err := service.recordHistory(ctx, state.CurrentVersion, verified.Version, store.UpdateStateApplying, actor, now, "authorized apply of verified staged bundle"); err != nil {
		revert()
		return UpdateApplyResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.apply", verified.Version, "authorized apply of verified staged bundle", requestID); err != nil {
		revert()
		return UpdateApplyResult{}, err
	}
	if err := writeAuthorizationMarker(service.configuration.StagingDir, marker); err != nil {
		revert()
		_ = service.recordAudit(ctx, actor, service.now().UTC(), "update.apply.failed", verified.Version, "authorization marker could not be written", requestID)
		return UpdateApplyResult{}, err
	}
	return UpdateApplyResult{
		State:        store.UpdateStateApplying,
		Version:      verified.Version,
		ManifestHash: verified.ManifestHash,
		IssuedAt:     now,
	}, nil
}

// AutoUpdate checks the manifest, downloads and stages the release bundle from
// the configured release source, and authorizes the apply. It runs in the
// background so the control request returns immediately; the durable state
// moves through checking, downloading, staged, and applying. It requires an
// explicit confirmation and never executes the apply procedure itself.
func (service *UpdateService) AutoUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateAutoResult, error) {
	if !service.configuration.Enabled || service.checker == nil || service.stager == nil {
		return UpdateAutoResult{}, ErrUpdateDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateAutoResult{}, err
	}
	if !confirm {
		return UpdateAutoResult{}, ErrUpdateConfirmationRequired
	}
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return UpdateAutoResult{}, fmt.Errorf("read update state: %w", err)
	}
	if updateStateInFlight(state.State) {
		return UpdateAutoResult{}, ErrUpdateInProgress
	}
	service.autoMu.Lock()
	if service.autoRunning {
		service.autoMu.Unlock()
		return UpdateAutoResult{}, ErrUpdateInProgress
	}
	service.autoRunning = true
	service.autoMu.Unlock()
	service.clearProgress()

	now := service.now().UTC()
	checking := state
	checking.State = store.UpdateStateChecking
	checking.LastError = ""
	checking.UpdatedAt = now
	if err := service.repository.SetState(ctx, checking); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, fmt.Errorf("persist checking update: %w", err)
	}
	if err := service.recordHistory(ctx, state.CurrentVersion, "", store.UpdateStateChecking, actor, now, "automatic update requested"); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.auto", "", "automatic update requested", requestID); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, err
	}
	go service.runAutoUpdate(actor, requestID)
	return UpdateAutoResult{State: store.UpdateStateChecking}, nil
}

func (service *UpdateService) finishAuto() {
	service.autoMu.Lock()
	service.autoRunning = false
	service.autoMu.Unlock()
}

func (service *UpdateService) runAutoUpdate(actor mitigation.Actor, requestID string) {
	defer service.finishAuto()
	ctx, cancel := context.WithTimeout(context.Background(), autoUpdateTimeout)
	defer cancel()

	availability, manifest := service.checker.CheckWithManifest(ctx)
	if availability.Status != update.AvailabilityAvailable {
		service.recordAutoOutcome(actor, requestID, updateStateForAvailability(availability), availability.Detail, availability.Reason)
		return
	}
	now := service.now().UTC()
	downloading := store.UpdateState{
		CurrentVersion: availability.CurrentVersion,
		StagedVersion:  manifest.Version,
		State:          store.UpdateStateDownloading,
		LastCheckAt:    availability.CheckedAt,
		UpdatedAt:      now,
	}
	if err := service.repository.SetState(ctx, downloading); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "could not persist the downloading state", "download_failed")
		return
	}
	if err := service.recordHistory(ctx, availability.CurrentVersion, manifest.Version, store.UpdateStateDownloading, actor, now, "downloading release bundle"); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "could not record the downloading state", "download_failed")
		return
	}
	bundle, err := service.checker.OpenBundle(ctx, manifest)
	if err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "release bundle could not be downloaded", "download_failed")
		return
	}
	defer bundle.Close()
	staged, err := service.stager.Stage(ctx, manifest, bundle)
	if err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "release bundle could not be verified and staged", "stage_failed")
		return
	}
	now = service.now().UTC()
	stagedState := store.UpdateState{
		CurrentVersion: availability.CurrentVersion,
		StagedVersion:  staged.Version,
		StagedPath:     staged.Path,
		StagedSHA256:   staged.ArchiveSHA256,
		State:          store.UpdateStateStaged,
		LastCheckAt:    availability.CheckedAt,
		UpdatedAt:      now,
	}
	if err := service.repository.SetState(ctx, stagedState); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "could not persist the staged state", "stage_failed")
		return
	}
	if err := service.recordHistory(ctx, availability.CurrentVersion, staged.Version, store.UpdateStateStaged, actor, now, "staged verified bundle"); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "could not record the staged state", "stage_failed")
		return
	}
	if err := service.recordAudit(ctx, actor, now, "update.download", staged.Version, "staged verified bundle", requestID); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "could not record the staged bundle", "stage_failed")
		return
	}
	if _, err := service.ApplyUpdate(ctx, actor, requestID, true); err != nil {
		service.recordAutoOutcome(actor, requestID, store.UpdateStateFailed, "the staged release could not be authorized for apply", "apply_failed")
		return
	}
}

// recordAutoOutcome persists a terminal automatic-update outcome and its audit
// entry. It uses a fresh bounded context so a cancelled download cannot prevent
// the failure from being recorded.
func (service *UpdateService) recordAutoOutcome(actor mitigation.Actor, requestID, state, detail, reason string) {
	service.recordOutcome(actor, requestID, state, detail, reason, "update.auto.result")
}

// recordSourceOutcome persists a terminal source-build outcome and its audit
// entry.
func (service *UpdateService) recordSourceOutcome(actor mitigation.Actor, requestID, state, detail, reason string) {
	service.recordOutcome(actor, requestID, state, detail, reason, "update.source.result")
}

func (service *UpdateService) recordOutcome(actor mitigation.Actor, requestID, state, detail, reason, operation string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := service.now().UTC()
	current, err := service.repository.GetState(ctx)
	if err != nil {
		return
	}
	current.State = state
	if state == store.UpdateStateFailed {
		current.LastError = detail
	} else {
		current.LastError = ""
	}
	current.UpdatedAt = now
	_ = service.repository.SetState(ctx, current)
	_ = service.recordHistory(ctx, current.CurrentVersion, "", state, actor, now, reason)
	_ = service.recordAudit(ctx, actor, now, operation, "", reason, requestID)
}

// SourceBuild fetches the configured repository and branch, builds the release
// locally, stages it, and authorizes the privileged helper to apply it. It runs
// in the background so the control request returns immediately; the durable
// state moves through fetching, building, staged, and applying. It requires an
// explicit confirmation and never executes the apply procedure itself.
func (service *UpdateService) SourceBuild(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateAutoResult, error) {
	if !service.configuration.Enabled || service.sourceBuilder == nil {
		return UpdateAutoResult{}, ErrSourceBuildDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateAutoResult{}, err
	}
	if !confirm {
		return UpdateAutoResult{}, ErrUpdateConfirmationRequired
	}
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return UpdateAutoResult{}, fmt.Errorf("read update state: %w", err)
	}
	if updateStateInFlight(state.State) {
		return UpdateAutoResult{}, ErrUpdateInProgress
	}
	service.autoMu.Lock()
	if service.autoRunning {
		service.autoMu.Unlock()
		return UpdateAutoResult{}, ErrUpdateInProgress
	}
	service.autoRunning = true
	service.autoMu.Unlock()
	service.clearProgress()

	now := service.now().UTC()
	fetching := state
	fetching.State = store.UpdateStateFetching
	fetching.LastError = ""
	fetching.UpdatedAt = now
	if err := service.repository.SetState(ctx, fetching); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, fmt.Errorf("persist fetching update: %w", err)
	}
	if err := service.recordHistory(ctx, state.CurrentVersion, "", store.UpdateStateFetching, actor, now, "source build update requested"); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.source", "", "source build update requested", requestID); err != nil {
		service.finishAuto()
		return UpdateAutoResult{}, err
	}
	service.setProgress("fetching", 5, "Fetching "+service.configuration.SourceBuild.Branch+" from the configured repository")
	go service.runSourceBuild(actor, requestID)
	return UpdateAutoResult{State: store.UpdateStateFetching}, nil
}

func (service *UpdateService) runSourceBuild(actor mitigation.Actor, requestID string) {
	defer service.finishAuto()
	ctx, cancel := context.WithTimeout(context.Background(), sourceBuildTimeout(service.configuration.SourceBuild))
	defer cancel()

	lastStage := ""
	progress := func(updateProgress update.SourceBuildProgress) {
		service.setProgress(updateProgress.Stage, updateProgress.Percent, updateProgress.Message)
		if updateProgress.Stage == lastStage {
			return
		}
		lastStage = updateProgress.Stage
		switch updateProgress.Stage {
		case "fetching":
			service.updateSourceState(store.UpdateStateFetching)
		case "building", "packaging", "staging":
			service.updateSourceState(store.UpdateStateBuilding)
		}
	}
	staged, err := service.sourceBuilder.Build(ctx, progress)
	if err != nil {
		service.recordSourceOutcome(actor, requestID, store.UpdateStateFailed, "source build failed", "source_build_failed")
		return
	}
	now := service.now().UTC()
	stagedState := store.UpdateState{
		CurrentVersion: build.Version,
		StagedVersion:  staged.Version,
		StagedPath:     staged.Path,
		StagedSHA256:   staged.ManifestHash,
		State:          store.UpdateStateStaged,
		LastCheckAt:    now,
		UpdatedAt:      now,
	}
	if err := service.repository.SetState(ctx, stagedState); err != nil {
		service.recordSourceOutcome(actor, requestID, store.UpdateStateFailed, "could not persist the staged source build", "stage_failed")
		return
	}
	if err := service.recordHistory(ctx, build.Version, staged.Version, store.UpdateStateStaged, actor, now, "staged verified source build"); err != nil {
		service.recordSourceOutcome(actor, requestID, store.UpdateStateFailed, "could not record the staged source build", "stage_failed")
		return
	}
	if err := service.recordAudit(ctx, actor, now, "update.source.staged", staged.Version, "staged verified source build", requestID); err != nil {
		service.recordSourceOutcome(actor, requestID, store.UpdateStateFailed, "could not record the staged source build", "stage_failed")
		return
	}
	if _, err := service.authorizeSourceApply(ctx, actor, requestID, stagedState); err != nil {
		service.recordSourceOutcome(actor, requestID, store.UpdateStateFailed, "the staged source build could not be authorized for apply", "apply_failed")
		return
	}
}

func (service *UpdateService) updateSourceState(state string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	current, err := service.repository.GetState(ctx)
	if err != nil || current.State == state {
		return
	}
	current.State = state
	current.UpdatedAt = service.now().UTC()
	_ = service.repository.SetState(ctx, current)
}

func updateStateInFlight(state string) bool {
	return state == store.UpdateStateChecking || state == store.UpdateStateFetching || state == store.UpdateStateBuilding || state == store.UpdateStateDownloading || state == store.UpdateStateApplying
}

func (service *UpdateService) authorizeSourceApply(ctx context.Context, actor mitigation.Actor, requestID string, state store.UpdateState) (UpdateApplyResult, error) {
	limits := update.BundleLimits{MaxBundleBytes: service.configuration.MaxBundleBytes, MaxFileBytes: service.configuration.MaxBundleBytes}
	if limits.MaxBundleBytes <= 0 || limits.MaxFileBytes <= 0 {
		limits = update.BundleLimits{MaxBundleBytes: update.DefaultMaxBundleBytes, MaxFileBytes: update.DefaultMaxFileBytes}
	}
	verified, err := update.VerifySourceStagedBundle(state.StagedPath, limits)
	if err != nil {
		return UpdateApplyResult{}, fmt.Errorf("re-verify staged source build: %w", err)
	}
	if verified.Version != state.StagedVersion || verified.ManifestHash != state.StagedSHA256 {
		return UpdateApplyResult{}, errors.New("staged source build does not match durable state")
	}
	now := service.now().UTC()
	nonce, err := newMarkerNonce()
	if err != nil {
		return UpdateApplyResult{}, err
	}
	marker := update.AuthorizationMarker{
		SchemaVersion: update.AuthorizationMarkerSchemaVersion,
		Operation:     update.OperationSourceApply,
		Version:       verified.Version,
		ManifestHash:  verified.ManifestHash,
		Nonce:         nonce,
		IssuedAt:      now.Format(time.RFC3339),
		Actor:         actor.ID,
	}
	if err := marker.Validate(); err != nil {
		return UpdateApplyResult{}, fmt.Errorf("validate authorization marker: %w", err)
	}
	applying := state
	applying.State = store.UpdateStateApplying
	applying.LastError = ""
	applying.UpdatedAt = now
	if err := service.repository.SetState(ctx, applying); err != nil {
		return UpdateApplyResult{}, fmt.Errorf("persist applying source build: %w", err)
	}
	service.setProgress("applying", 90, "Applying the update")
	revert := func() {
		state.UpdatedAt = service.now().UTC()
		_ = service.repository.SetState(ctx, state)
	}
	if err := service.recordHistory(ctx, state.CurrentVersion, verified.Version, store.UpdateStateApplying, actor, now, "authorized apply of verified source build"); err != nil {
		revert()
		return UpdateApplyResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.source.apply", verified.Version, "authorized apply of verified source build", requestID); err != nil {
		revert()
		return UpdateApplyResult{}, err
	}
	if err := writeAuthorizationMarker(service.configuration.StagingDir, marker); err != nil {
		revert()
		_ = service.recordAudit(ctx, actor, service.now().UTC(), "update.source.apply.failed", verified.Version, "authorization marker could not be written", requestID)
		return UpdateApplyResult{}, err
	}
	return UpdateApplyResult{
		State:        store.UpdateStateApplying,
		Version:      verified.Version,
		ManifestHash: verified.ManifestHash,
		IssuedAt:     now,
	}, nil
}

func sourceBuildTimeout(configuration config.SourceBuildConfig) time.Duration {
	if configuration.BuildTimeout <= 0 {
		return update.DefaultSourceBuildTimeout
	}
	return configuration.BuildTimeout
}

func (service *UpdateService) setProgress(stage string, percent int, message string) {
	service.progressMu.Lock()
	defer service.progressMu.Unlock()
	service.progress = &UpdateProgress{Stage: stage, Percent: percent, Message: message, UpdatedAt: service.now().UTC()}
}

func (service *UpdateService) clearProgress() {
	service.progressMu.Lock()
	defer service.progressMu.Unlock()
	service.progress = nil
}

func (service *UpdateService) currentProgress(state string) *UpdateProgress {
	service.progressMu.Lock()
	defer service.progressMu.Unlock()
	if service.progress != nil && updateStateInFlight(state) {
		progress := *service.progress
		return &progress
	}
	percent, stage, message := progressForState(state)
	if percent < 0 {
		return nil
	}
	return &UpdateProgress{Stage: stage, Percent: percent, Message: message, UpdatedAt: service.now().UTC()}
}

func progressForState(state string) (int, string, string) {
	switch state {
	case store.UpdateStateChecking:
		return 10, "checking", "Checking the configured release source"
	case store.UpdateStateFetching:
		return 10, "fetching", "Fetching the configured branch"
	case store.UpdateStateBuilding:
		return 50, "building", "Building the release"
	case store.UpdateStateDownloading:
		return 40, "downloading", "Downloading and verifying the release bundle"
	case store.UpdateStateStaged:
		return 70, "staged", "Verified bundle staged and ready to apply"
	case store.UpdateStateApplying:
		return 90, "applying", "Applying the update"
	case store.UpdateStateApplied:
		return 100, "applied", "Update applied"
	case store.UpdateStateFailed:
		return 100, "failed", "Update failed"
	case store.UpdateStateRolledBack:
		return 100, "rolled_back", "Update rolled back"
	default:
		return -1, "", ""
	}
}

// RollbackUpdate re-verifies the staged bundle for the currently installed
// version, writes the bounded rollback authorization marker the root helper
// trusts, and records the authorization.
//
// It requires an explicit confirmation, never executes the rollback procedure,
// and never returns the staging path or the marker contents. The marker is
// written only after the durable state and audit entry are recorded. The helper
// determines the previous version from the versioned install layout, so the
// daemon never supplies a filesystem path.
func (service *UpdateService) RollbackUpdate(ctx context.Context, actor mitigation.Actor, requestID string, confirm bool) (UpdateRollbackResult, error) {
	if !service.configuration.Enabled || service.checker == nil || service.stager == nil {
		return UpdateRollbackResult{}, ErrUpdateDisabled
	}
	if err := validateUpdateActor(actor); err != nil {
		return UpdateRollbackResult{}, err
	}
	if !confirm {
		return UpdateRollbackResult{}, ErrUpdateConfirmationRequired
	}
	state, err := service.repository.GetState(ctx)
	if err != nil {
		return UpdateRollbackResult{}, fmt.Errorf("read update state: %w", err)
	}
	if state.State != store.UpdateStateApplied || state.CurrentVersion == "" {
		return UpdateRollbackResult{}, ErrUpdateNotApplied
	}
	// The staged bundle for the currently installed version is the bundle that
	// was applied. Re-verify it so the rollback marker binds to the exact
	// applied release.
	staged := store.UpdateState{
		CurrentVersion: state.CurrentVersion,
		StagedVersion:  state.CurrentVersion,
		StagedPath:     filepath.Join(service.configuration.StagingDir, "versions", state.CurrentVersion),
		State:          store.UpdateStateStaged,
	}
	verified, err := service.verifyStagedBundle(staged)
	if err != nil {
		return UpdateRollbackResult{}, fmt.Errorf("re-verify applied bundle: %w", err)
	}
	now := service.now().UTC()
	nonce, err := newMarkerNonce()
	if err != nil {
		return UpdateRollbackResult{}, err
	}
	marker := update.AuthorizationMarker{
		SchemaVersion: update.AuthorizationMarkerSchemaVersion,
		Operation:     update.OperationRollback,
		Version:       verified.Version,
		ManifestHash:  verified.ManifestHash,
		Nonce:         nonce,
		IssuedAt:      now.Format(time.RFC3339),
		Actor:         actor.ID,
	}
	if err := marker.Validate(); err != nil {
		return UpdateRollbackResult{}, fmt.Errorf("validate authorization marker: %w", err)
	}

	service.clearProgress()
	applying := state
	applying.State = store.UpdateStateApplying
	applying.LastError = ""
	applying.UpdatedAt = now
	if err := service.repository.SetState(ctx, applying); err != nil {
		return UpdateRollbackResult{}, fmt.Errorf("persist applying rollback: %w", err)
	}
	revert := func() {
		state.UpdatedAt = service.now().UTC()
		_ = service.repository.SetState(ctx, state)
	}
	if err := service.recordHistory(ctx, state.CurrentVersion, "", store.UpdateStateApplying, actor, now, "authorized rollback of the installed version"); err != nil {
		revert()
		return UpdateRollbackResult{}, err
	}
	if err := service.recordAudit(ctx, actor, now, "update.rollback", verified.Version, "authorized rollback of the installed version", requestID); err != nil {
		revert()
		return UpdateRollbackResult{}, err
	}
	if err := writeAuthorizationMarker(service.configuration.StagingDir, marker); err != nil {
		revert()
		_ = service.recordAudit(ctx, actor, service.now().UTC(), "update.rollback.failed", verified.Version, "authorization marker could not be written", requestID)
		return UpdateRollbackResult{}, err
	}
	return UpdateRollbackResult{
		State:        store.UpdateStateApplying,
		Version:      verified.Version,
		ManifestHash: verified.ManifestHash,
		IssuedAt:     now,
	}, nil
}

// verifyStagedBundle re-verifies the durable staged bundle before authorization.
//
// It binds the durable state to the staged.json marker, the signed release
// manifest, and every artifact checksum. It never mutates the staging directory.
func (service *UpdateService) verifyStagedBundle(state store.UpdateState) (update.VerifiedBundle, error) {
	stagingRoot := filepath.Clean(service.configuration.StagingDir)
	stagedPath := filepath.Clean(state.StagedPath)
	if !filepath.IsAbs(stagedPath) {
		return update.VerifiedBundle{}, errors.New("staged bundle path is not absolute")
	}
	versionsRoot := filepath.Join(stagingRoot, "versions")
	if !strings.HasPrefix(stagedPath, versionsRoot+string(os.PathSeparator)) {
		return update.VerifiedBundle{}, errors.New("staged bundle path is outside the versioned staging directory")
	}
	if state.StagedVersion == "" || filepath.Base(state.StagedVersion) != state.StagedVersion || strings.ContainsAny(state.StagedVersion, "/\\") {
		return update.VerifiedBundle{}, errors.New("staged version is not a safe path segment")
	}
	if filepath.Base(stagedPath) != state.StagedVersion {
		return update.VerifiedBundle{}, errors.New("staged bundle path does not match the staged version")
	}
	info, err := os.Lstat(stagedPath)
	if err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("inspect staged bundle: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return update.VerifiedBundle{}, errors.New("staged bundle is not a regular directory")
	}
	maxManifestBytes := service.configuration.MaxManifestBytes
	if maxManifestBytes <= 0 {
		maxManifestBytes = update.DefaultMaxManifestBytes
	}
	stagedMarkerContents, err := readBoundedUpdateFile(filepath.Join(stagedPath, update.StagedMarkerName), maxManifestBytes)
	if err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("read staged marker: %w", err)
	}
	var stagedMarker update.StagedMarker
	if err := json.Unmarshal(stagedMarkerContents, &stagedMarker); err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("decode staged marker: %w", err)
	}
	if stagedMarker.SchemaVersion != update.StagedMarkerSchemaVersion {
		return update.VerifiedBundle{}, errors.New("staged marker schema version is unsupported")
	}
	if stagedMarker.Version != state.StagedVersion {
		return update.VerifiedBundle{}, errors.New("staged marker version does not match durable state")
	}
	manifestContents, err := readBoundedUpdateFile(filepath.Join(stagedPath, "release.json"), maxManifestBytes)
	if err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("read release manifest: %w", err)
	}
	manifest, err := update.ParseManifest(manifestContents)
	if err != nil {
		return update.VerifiedBundle{}, err
	}
	if manifest.Version != state.StagedVersion {
		return update.VerifiedBundle{}, errors.New("manifest version does not match durable state")
	}
	publicKey, err := update.ParsePublicKey(service.configuration.PublicKey)
	if err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("parse update public key: %w", err)
	}
	if err := update.VerifyManifest(manifest, publicKey); err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("verify manifest: %w", err)
	}
	if err := verifyDetachedUpdateSignature(manifest, stagedPath, maxManifestBytes); err != nil {
		return update.VerifiedBundle{}, err
	}
	manifestHash, err := update.ManifestHash(manifest)
	if err != nil {
		return update.VerifiedBundle{}, err
	}
	if manifestHash != stagedMarker.ManifestHash {
		return update.VerifiedBundle{}, errors.New("manifest hash does not match the staged marker")
	}
	limits := update.BundleLimits{MaxBundleBytes: service.configuration.MaxBundleBytes, MaxFileBytes: service.configuration.MaxBundleBytes}
	if limits.MaxBundleBytes <= 0 || limits.MaxFileBytes <= 0 {
		limits = update.BundleLimits{MaxBundleBytes: update.DefaultMaxBundleBytes, MaxFileBytes: update.DefaultMaxFileBytes}
	}
	if err := update.VerifyBundle(manifest, stagedPath, limits.MaxFileBytes); err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("verify bundle: %w", err)
	}
	if err := update.ValidateStagedBundleDirectory(stagedPath, limits); err != nil {
		return update.VerifiedBundle{}, fmt.Errorf("validate staged bundle: %w", err)
	}
	return update.VerifiedBundle{
		Version:      manifest.Version,
		Path:         stagedPath,
		Manifest:     manifest,
		ManifestHash: manifestHash,
		Artifacts:    manifest.Artifacts,
		MaxFileBytes: limits.MaxFileBytes,
	}, nil
}

// verifyDetachedUpdateSignature checks that release.json.sig, when present,
// matches the signature embedded in release.json.
func verifyDetachedUpdateSignature(manifest update.Manifest, stagedPath string, maxBytes int64) error {
	contents, err := readBoundedUpdateFile(filepath.Join(stagedPath, "release.json.sig"), maxBytes)
	switch {
	case err == nil:
		if strings.TrimSpace(string(contents)) != manifest.Signature {
			return errors.New("release.json and release.json.sig signatures differ")
		}
		return nil
	case errors.Is(err, os.ErrNotExist):
		return nil
	default:
		return fmt.Errorf("read detached signature: %w", err)
	}
}

// writeAuthorizationMarker atomically writes the bounded marker the root helper watches.
func writeAuthorizationMarker(stagingDir string, marker update.AuthorizationMarker) error {
	if stagingDir == "" || !filepath.IsAbs(stagingDir) {
		return errors.New("staging directory must be an absolute path")
	}
	contents, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return fmt.Errorf("encode authorization marker: %w", err)
	}
	contents = append(contents, '\n')
	if int64(len(contents)) > update.DefaultMaxMarkerBytes {
		return errors.New("authorization marker exceeds the size bound")
	}
	if err := os.MkdirAll(stagingDir, 0o750); err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	temp, err := os.CreateTemp(stagingDir, ".authorization-*")
	if err != nil {
		return fmt.Errorf("create authorization marker: %w", err)
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			temp.Close()
			os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return fmt.Errorf("secure authorization marker: %w", err)
	}
	if _, err := temp.Write(contents); err != nil {
		return fmt.Errorf("write authorization marker: %w", err)
	}
	if err := temp.Sync(); err != nil {
		return fmt.Errorf("sync authorization marker: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close authorization marker: %w", err)
	}
	if err := os.Rename(tempPath, filepath.Join(stagingDir, update.AuthorizationMarkerName)); err != nil {
		return fmt.Errorf("commit authorization marker: %w", err)
	}
	cleanup = false
	return nil
}

// readBoundedUpdateFile reads a regular file and rejects it when it exceeds maxBytes.
func readBoundedUpdateFile(path string, maxBytes int64) ([]byte, error) {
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
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(contents)) > maxBytes {
		return nil, errors.New("file exceeds the size bound")
	}
	return contents, nil
}

// newMarkerNonce returns a bounded opaque nonce for the authorization marker.
func newMarkerNonce() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate authorization nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func (service *UpdateService) recordHistory(ctx context.Context, fromVersion, toVersion, state string, actor mitigation.Actor, now time.Time, detail string) error {
	history := store.UpdateHistory{
		ID:          uuid.NewString(),
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		State:       state,
		Actor:       actor.ID,
		OccurredAt:  now,
		Detail:      detail,
	}
	if err := service.repository.AppendHistory(ctx, history); err != nil {
		return fmt.Errorf("append update history: %w", err)
	}
	return nil
}

func (service *UpdateService) recordAudit(ctx context.Context, actor mitigation.Actor, now time.Time, operation, targetID, reason, requestID string) error {
	record := store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  now,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   operation,
		TargetType:  "update",
		TargetID:    targetID,
		Reason:      reason,
		RequestID:   requestID,
	}
	if err := service.audit.Record(ctx, record); err != nil {
		return fmt.Errorf("record update audit: %w", err)
	}
	return nil
}

func validateUpdateActor(actor mitigation.Actor) error {
	if actor.ID == "" || len(actor.ID) > 256 {
		return errors.New("authenticated actor is invalid")
	}
	return nil
}

func updateStateForAvailability(availability update.Availability) string {
	switch availability.Status {
	case update.AvailabilityAvailable:
		return store.UpdateStateAvailable
	case update.AvailabilityUpToDate, update.AvailabilityPinned, update.AvailabilityIncompatible:
		return store.UpdateStateIdle
	default:
		return store.UpdateStateFailed
	}
}

// buildUpdateService constructs the bounded update service when the feature is
// enabled. It returns a disabled service when update.enabled is false so status
// remains readable without constructing an outbound client.
func buildUpdateService(configuration config.UpdateConfig, repository store.UpdateRepository, audit store.AuditWriter) (*UpdateService, error) {
	if !configuration.Enabled {
		return NewUpdateService(configuration, nil, nil, nil, repository, audit), nil
	}
	var checker *update.Checker
	var stager *update.Stager
	if configuration.ManifestURL != "" && configuration.PublicKey != "" {
		publicKey, err := update.ParsePublicKey(configuration.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("parse update public key: %w", err)
		}
		checker, err = update.NewChecker(update.CheckerOptions{
			Client:           &http.Client{Timeout: update.DefaultRequestTimeout},
			Source:           configuration.ManifestURL,
			Channel:          configuration.Channel,
			PinnedVersion:    configuration.PinnedVersion,
			PublicKey:        publicKey,
			CurrentVersion:   build.Version,
			AllowPrerelease:  configuration.AllowPrerelease,
			MaxManifestBytes: configuration.MaxManifestBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("create update checker: %w", err)
		}
		stager, err = update.NewStager(update.StagerOptions{
			StagingDir:     configuration.StagingDir,
			Limits:         update.BundleLimits{MaxBundleBytes: configuration.MaxBundleBytes, MaxFileBytes: configuration.MaxBundleBytes},
			MaxBundleBytes: configuration.MaxBundleBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("create update stager: %w", err)
		}
	}
	var sourceBuilder *update.SourceBuilder
	if configuration.SourceBuild.Enabled {
		builder, err := update.NewSourceBuilder(update.SourceBuilderOptions{
			StagingDir:     configuration.StagingDir,
			RepositoryURL:  configuration.SourceBuild.RepositoryURL,
			Branch:         configuration.SourceBuild.Branch,
			Limits:         update.BundleLimits{MaxBundleBytes: configuration.MaxBundleBytes, MaxFileBytes: configuration.MaxBundleBytes},
			MaxBundleBytes: configuration.MaxBundleBytes,
			Timeout:        configuration.SourceBuild.BuildTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("create source builder: %w", err)
		}
		sourceBuilder = builder
	}
	return NewUpdateService(configuration, checker, stager, sourceBuilder, repository, audit), nil
}
