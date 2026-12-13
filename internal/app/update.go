package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/build"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
	"github.com/nginx-guard/nginx-guard/internal/update"
)

// ErrUpdateDisabled indicates the opt-in update feature is not enabled.
var ErrUpdateDisabled = errors.New("the update feature is disabled")

// UpdateStatus is the transport-safe update lifecycle view. It never exposes
// the manifest URL, the staging path, or raw artifact bytes.
type UpdateStatus struct {
	Enabled        bool       `json:"enabled"`
	State          string     `json:"state"`
	CurrentVersion string     `json:"current_version"`
	StagedVersion  string     `json:"staged_version,omitempty"`
	Channel        string     `json:"channel"`
	LastCheckAt    *time.Time `json:"last_check_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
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

// UpdateService exposes the bounded update lifecycle through the control API.
type UpdateService struct {
	configuration config.UpdateConfig
	checker       *update.Checker
	stager        *update.Stager
	repository    store.UpdateRepository
	audit         store.AuditWriter
	now           func() time.Time
}

// NewUpdateService binds the update domain to durable state and audit.
func NewUpdateService(configuration config.UpdateConfig, checker *update.Checker, stager *update.Stager, repository store.UpdateRepository, audit store.AuditWriter) *UpdateService {
	return &UpdateService{
		configuration: configuration,
		checker:       checker,
		stager:        stager,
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
		Enabled:        service.configuration.Enabled,
		State:          state.State,
		CurrentVersion: state.CurrentVersion,
		StagedVersion:  state.StagedVersion,
		Channel:        service.configuration.Channel,
		LastError:      state.LastError,
		UpdatedAt:      state.UpdatedAt,
	}
	if !state.LastCheckAt.IsZero() {
		checkedAt := state.LastCheckAt
		status.LastCheckAt = &checkedAt
	}
	return status, nil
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
		return NewUpdateService(configuration, nil, nil, repository, audit), nil
	}
	publicKey, err := update.ParsePublicKey(configuration.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse update public key: %w", err)
	}
	checker, err := update.NewChecker(update.CheckerOptions{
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
	stager, err := update.NewStager(update.StagerOptions{
		StagingDir:     configuration.StagingDir,
		Limits:         update.BundleLimits{MaxBundleBytes: configuration.MaxBundleBytes, MaxFileBytes: configuration.MaxBundleBytes},
		MaxBundleBytes: configuration.MaxBundleBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("create update stager: %w", err)
	}
	return NewUpdateService(configuration, checker, stager, repository, audit), nil
}
