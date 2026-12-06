// Package mitigation validates and applies manual address blocks through domain interfaces.
package mitigation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

const (
	ReasonManualOperatorRequest = "manual_operator_request"
	maxReasonLength             = 512
)

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

var (
	// ErrInvalidTarget indicates an address or CIDR that cannot be safely normalized.
	ErrInvalidTarget = errors.New("block target is invalid")
	// ErrNonHostPrefix prevents a prefix from being represented as an exact-address timeout element.
	ErrNonHostPrefix = errors.New("only host address prefixes are supported by the current firewall foundation")
	// ErrProtectedTarget indicates a range excluded from host-level enforcement.
	ErrProtectedTarget = errors.New("block target is protected")
	// ErrAllowlistedTarget indicates an operator-managed exemption.
	ErrAllowlistedTarget = errors.New("block target is allowlisted")
	// ErrNoDirectSource indicates that the configured topology cannot safely enforce an origin host block.
	ErrNoDirectSource = errors.New("no enabled direct source is eligible for host-level enforcement")
	// ErrDurationOutOfBounds indicates a manual expiration outside configured bounds.
	ErrDurationOutOfBounds = errors.New("block duration is outside configured bounds")
	// ErrDuplicateBlock indicates a pending or active desired block for the same host already exists.
	ErrDuplicateBlock = errors.New("a pending or active block already exists for this address")
	// ErrBlockCapacity indicates that the configured bounded active set cap has been reached.
	ErrBlockCapacity = errors.New("the configured active block capacity has been reached")
	// ErrPlanNotAuthorized indicates that an operator has not explicitly approved the exact typed firewall plan.
	ErrPlanNotAuthorized = errors.New("the current firewall plan has not been explicitly authorized for mutation")
	// ErrInvalidReason indicates missing, oversized, or unsafe operator explanation text.
	ErrInvalidReason = errors.New("reason is invalid")
)

// Config defines safety constraints for manual mitigation.
type Config struct {
	MinimumDuration      time.Duration
	MaximumDuration      time.Duration
	MaximumActiveBans    int
	ProtectedPrefixes    []netip.Prefix
	TrustedProxyPrefixes []netip.Prefix
	EnabledDirectSources int
}

// Actor identifies an authenticated local peer or browser account without recording credentials.
type Actor struct {
	ID     string
	UID    *int
	UserID string
}

// AddRequest describes a bounded manual block request at the application boundary.
type AddRequest struct {
	Target    string
	Duration  time.Duration
	Reason    string
	Actor     Actor
	RequestID string
}

// RemoveRequest describes an early manual unblock request.
type RemoveRequest struct {
	Target    string
	Reason    string
	Actor     Actor
	RequestID string
}

// AllowRequest describes a persistent address exemption.
type AllowRequest struct {
	Target    string
	Reason    string
	Actor     Actor
	RequestID string
}

// Service applies all manual-mitigation validation before persistence or firewall operations.
type Service struct {
	configuration  Config
	bans           store.BanRepository
	allows         store.AllowRepository
	authorizations store.FirewallAuthorizationRepository
	mutator        firewall.Mutator
	plan           firewall.Plan
	now            func() time.Time
	newID          func() (string, error)
}

// NewService creates a mitigation service with no transport, SQLite-driver, or nftables-library dependency.
func NewService(configuration Config, bans store.BanRepository, allows store.AllowRepository, authorizations store.FirewallAuthorizationRepository, mutator firewall.Mutator, plan firewall.Plan) (*Service, error) {
	if configuration.MinimumDuration <= 0 || configuration.MaximumDuration < configuration.MinimumDuration || configuration.MaximumActiveBans <= 0 {
		return nil, errors.New("manual mitigation configuration is invalid")
	}
	if bans == nil || allows == nil || authorizations == nil || mutator == nil {
		return nil, errors.New("manual mitigation dependencies are required")
	}
	if err := plan.Validate(); err != nil {
		return nil, fmt.Errorf("validate firewall plan: %w", err)
	}
	return &Service{
		configuration:  configuration,
		bans:           bans,
		allows:         allows,
		authorizations: authorizations,
		mutator:        mutator,
		plan:           plan,
		now:            func() time.Time { return time.Now().UTC() },
		newID:          randomID,
	}, nil
}

// Add validates, persists, applies, confirms, and records one temporary host block.
func (service *Service) Add(ctx context.Context, request AddRequest) (store.Ban, error) {
	now := service.now().UTC()
	prefix, err := parseHostPrefix(request.Target)
	if err != nil {
		return store.Ban{}, err
	}
	if err := service.validateActor(request.Actor); err != nil {
		return store.Ban{}, err
	}
	if err := service.validateDuration(request.Duration); err != nil {
		return store.Ban{}, err
	}
	reason, err := validateReason(request.Reason)
	if err != nil {
		return store.Ban{}, err
	}
	if service.configuration.EnabledDirectSources == 0 {
		return store.Ban{}, ErrNoDirectSource
	}
	if service.isProtected(prefix.Addr()) {
		return store.Ban{}, ErrProtectedTarget
	}
	allows, err := service.allows.List(ctx)
	if err != nil {
		return store.Ban{}, fmt.Errorf("list allowlist entries: %w", err)
	}
	if containsAllowEntry(allows, prefix.Addr()) {
		return store.Ban{}, ErrAllowlistedTarget
	}
	if _, err := service.bans.FindCurrent(ctx, familyFor(prefix.Addr()), prefix.String()); err == nil {
		return store.Ban{}, ErrDuplicateBlock
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.Ban{}, fmt.Errorf("check duplicate block: %w", err)
	}
	if err := service.requirePlanAuthorization(ctx); err != nil {
		return store.Ban{}, err
	}
	id, err := service.newID()
	if err != nil {
		return store.Ban{}, fmt.Errorf("create ban identifier: %w", err)
	}
	expiresAt := now.Add(request.Duration)
	ban := store.Ban{
		ID:         id,
		Family:     familyFor(prefix.Addr()),
		CIDR:       prefix.String(),
		State:      store.BanStatePending,
		Origin:     store.BanOriginManual,
		ReasonCode: ReasonManualOperatorRequest,
		ReasonText: reason,
		CreatedBy:  request.Actor.ID,
		CreatedAt:  now,
		ExpiresAt:  expiresAt,
		UpdatedAt:  now,
	}
	pendingAudit, err := service.audit(request.Actor, now, "block.create.pending", "ban", ban.ID, reason, "", ban, request.RequestID)
	if err != nil {
		return store.Ban{}, err
	}
	if err := service.bans.CreatePendingWithinLimit(ctx, ban, service.configuration.MaximumActiveBans, pendingAudit); err != nil {
		if errors.Is(err, store.ErrCapacity) {
			return store.Ban{}, ErrBlockCapacity
		}
		if errors.Is(err, store.ErrConflict) {
			return store.Ban{}, ErrDuplicateBlock
		}
		return store.Ban{}, fmt.Errorf("persist pending block: %w", err)
	}
	if err := service.mutator.Mutate(ctx, service.plan, firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{{Address: prefix.Addr(), ExpiresAt: expiresAt}}}); err != nil {
		failure := stableFailure(err)
		failedAt := service.now().UTC()
		failedAudit, auditErr := service.audit(request.Actor, failedAt, "block.create.failed", "ban", ban.ID, reason, ban, store.Ban{ID: ban.ID, State: store.BanStateFailed, NFTSyncError: failure}, request.RequestID)
		if auditErr != nil {
			return ban, fmt.Errorf("apply block: %v; create failure audit record: %w", err, auditErr)
		}
		markErr := service.bans.MarkFailed(ctx, ban.ID, failure, failedAt, failedAudit)
		if markErr != nil {
			return ban, fmt.Errorf("apply block: %v; record failed state: %w", err, markErr)
		}
		ban.State = store.BanStateFailed
		ban.NFTSyncError = failure
		return ban, fmt.Errorf("apply block: %w", err)
	}
	activatedAt := service.now().UTC()
	activeAudit, err := service.audit(request.Actor, activatedAt, "block.create.active", "ban", ban.ID, reason, ban, store.Ban{ID: ban.ID, State: store.BanStateActive, ExpiresAt: expiresAt, AppliedAt: activatedAt}, request.RequestID)
	if err != nil {
		return ban, err
	}
	if err := service.bans.MarkActive(ctx, ban.ID, activatedAt, activeAudit); err != nil {
		return ban, fmt.Errorf("record confirmed block: %w", err)
	}
	ban.State = store.BanStateActive
	ban.AppliedAt = activatedAt
	return ban, nil
}

// Remove confirms kernel removal before recording an active block as revoked.
func (service *Service) Remove(ctx context.Context, request RemoveRequest) (store.Ban, error) {
	prefix, err := parseHostPrefix(request.Target)
	if err != nil {
		return store.Ban{}, err
	}
	if err := service.validateActor(request.Actor); err != nil {
		return store.Ban{}, err
	}
	reason, err := validateReason(request.Reason)
	if err != nil {
		return store.Ban{}, err
	}
	ban, err := service.bans.FindCurrent(ctx, familyFor(prefix.Addr()), prefix.String())
	if errors.Is(err, store.ErrNotFound) {
		return store.Ban{}, store.ErrNotFound
	}
	if err != nil {
		return store.Ban{}, fmt.Errorf("find block to remove: %w", err)
	}
	if ban.State != store.BanStateActive {
		return store.Ban{}, store.ErrConflict
	}
	if err := service.requirePlanAuthorization(ctx); err != nil {
		return store.Ban{}, err
	}
	if err := service.mutator.Mutate(ctx, service.plan, firewall.Change{Operation: firewall.MutationRemove, Elements: []firewall.Element{{Address: prefix.Addr()}}}); err != nil {
		at := service.now().UTC()
		failure := stableFailure(err)
		failureAudit, auditErr := service.audit(request.Actor, at, "block.remove.failed", "ban", ban.ID, reason, ban, ban, request.RequestID)
		if auditErr != nil {
			return ban, fmt.Errorf("remove block: %v; create failure audit record: %w", err, auditErr)
		}
		if recordErr := service.bans.RecordSyncError(ctx, ban.ID, failure, at, failureAudit); recordErr != nil {
			return ban, fmt.Errorf("remove block: %v; record synchronization failure: %w", err, recordErr)
		}
		return ban, fmt.Errorf("remove block: %w", err)
	}
	at := service.now().UTC()
	revokeAudit, err := service.audit(request.Actor, at, "block.remove.revoked", "ban", ban.ID, reason, ban, store.Ban{ID: ban.ID, State: store.BanStateRevoked, RevokedAt: at}, request.RequestID)
	if err != nil {
		return ban, err
	}
	if err := service.bans.MarkRevoked(ctx, ban.ID, at, revokeAudit); err != nil {
		return ban, fmt.Errorf("record revoked block: %w", err)
	}
	ban.State = store.BanStateRevoked
	ban.RevokedAt = at
	return ban, nil
}

// List expires elapsed desired state and returns bounded ban history.
func (service *Service) List(ctx context.Context, filter store.BanFilter) ([]store.Ban, error) {
	if err := service.bans.MarkExpiredBefore(ctx, service.now().UTC()); err != nil {
		return nil, fmt.Errorf("expire elapsed blocks: %w", err)
	}
	return service.bans.List(ctx, filter)
}

// AddAllow persists a normalized address or CIDR exemption without changing nftables.
func (service *Service) AddAllow(ctx context.Context, request AllowRequest) (store.AllowEntry, error) {
	prefix, err := parsePrefix(request.Target)
	if err != nil {
		return store.AllowEntry{}, err
	}
	if err := service.validateActor(request.Actor); err != nil {
		return store.AllowEntry{}, err
	}
	reason, err := validateReason(request.Reason)
	if err != nil {
		return store.AllowEntry{}, err
	}
	id, err := service.newID()
	if err != nil {
		return store.AllowEntry{}, fmt.Errorf("create allowlist identifier: %w", err)
	}
	now := service.now().UTC()
	entry := store.AllowEntry{ID: id, Family: familyFor(prefix.Addr()), CIDR: prefix.String(), Reason: reason, CreatedBy: request.Actor.ID, CreatedAt: now}
	createAudit, err := service.audit(request.Actor, now, "allow.create", "allow", entry.ID, reason, "", entry, request.RequestID)
	if err != nil {
		return store.AllowEntry{}, err
	}
	if err := service.allows.Create(ctx, entry, createAudit); err != nil {
		return store.AllowEntry{}, err
	}
	return entry, nil
}

// RemoveAllow removes an exemption without creating a block.
func (service *Service) RemoveAllow(ctx context.Context, request AllowRequest) error {
	prefix, err := parsePrefix(request.Target)
	if err != nil {
		return err
	}
	if err := service.validateActor(request.Actor); err != nil {
		return err
	}
	reason, err := validateReason(request.Reason)
	if err != nil {
		return err
	}
	now := service.now().UTC()
	removeAudit, err := service.audit(request.Actor, now, "allow.remove", "allow", prefix.String(), reason, store.AllowEntry{Family: familyFor(prefix.Addr()), CIDR: prefix.String()}, "", request.RequestID)
	if err != nil {
		return err
	}
	return service.allows.Remove(ctx, familyFor(prefix.Addr()), prefix.String(), removeAudit)
}

// ListAllows returns all current normalized exemptions.
func (service *Service) ListAllows(ctx context.Context) ([]store.AllowEntry, error) {
	return service.allows.List(ctx)
}

// AuthorizePlan persists explicit operator approval for the complete typed firewall plan.
func (service *Service) AuthorizePlan(ctx context.Context, actor Actor, requestID string) (string, error) {
	if err := service.validateActor(actor); err != nil {
		return "", err
	}
	fingerprint, err := service.plan.Fingerprint()
	if err != nil {
		return "", err
	}
	now := service.now().UTC()
	authorization := store.FirewallAuthorization{PlanFingerprint: fingerprint, TableFamily: string(service.plan.Table.Family), TableName: service.plan.Table.Name, AuthorizedBy: actor.ID, AuthorizedAt: now}
	authorizationAudit, err := service.audit(actor, now, "firewall.authorize", "firewall_plan", fingerprint, "explicit operator authorization for typed plan", "", authorization, requestID)
	if err != nil {
		return "", err
	}
	if err := service.authorizations.Authorize(ctx, authorization, authorizationAudit); err != nil {
		return "", err
	}
	return fingerprint, nil
}

// Recover reapplies unexpired desired blocks after a daemon restart and records any synchronization failures.
func (service *Service) Recover(ctx context.Context, actor Actor) error {
	now := service.now().UTC()
	if err := service.bans.MarkExpiredBefore(ctx, now); err != nil {
		return fmt.Errorf("expire elapsed blocks before recovery: %w", err)
	}
	bans, err := service.bans.ListDesiredActive(ctx, now)
	if err != nil {
		return err
	}
	if len(bans) == 0 {
		return nil
	}
	if service.configuration.EnabledDirectSources == 0 {
		return ErrNoDirectSource
	}
	if err := service.requirePlanAuthorization(ctx); err != nil {
		return err
	}
	for _, ban := range bans {
		prefix, parseErr := parseHostPrefix(ban.CIDR)
		if parseErr != nil {
			return fmt.Errorf("parse durable block %q: %w", ban.ID, parseErr)
		}
		change := firewall.Change{Operation: firewall.MutationAdd, Elements: []firewall.Element{{Address: prefix.Addr(), ExpiresAt: ban.ExpiresAt}}}
		if mutationErr := service.mutator.Mutate(ctx, service.plan, change); mutationErr != nil {
			failure := stableFailure(mutationErr)
			at := service.now().UTC()
			audit, auditErr := service.audit(actor, at, "block.recovery.failed", "ban", ban.ID, failure, ban, ban, "")
			if auditErr != nil {
				return fmt.Errorf("recover block %q: %v; create failure audit record: %w", ban.ID, mutationErr, auditErr)
			}
			if recordErr := service.bans.RecordSyncError(ctx, ban.ID, failure, at, audit); recordErr != nil {
				return fmt.Errorf("recover block %q: %v; record failure: %w", ban.ID, mutationErr, recordErr)
			}
			continue
		}
		if ban.State == store.BanStatePending {
			at := service.now().UTC()
			recoveryAudit, auditErr := service.audit(actor, at, "block.recovery.active", "ban", ban.ID, "confirmed during restart recovery", ban, store.Ban{ID: ban.ID, State: store.BanStateActive}, "")
			if auditErr != nil {
				return fmt.Errorf("create recovery audit for pending block %q: %w", ban.ID, auditErr)
			}
			if err := service.bans.MarkActive(ctx, ban.ID, at, recoveryAudit); err != nil {
				return fmt.Errorf("record recovered pending block %q: %w", ban.ID, err)
			}
		}
	}
	return nil
}

func (service *Service) requirePlanAuthorization(ctx context.Context) error {
	fingerprint, err := service.plan.Fingerprint()
	if err != nil {
		return err
	}
	authorized, err := service.authorizations.IsAuthorized(ctx, fingerprint)
	if err != nil {
		return fmt.Errorf("check firewall plan authorization: %w", err)
	}
	if !authorized {
		return ErrPlanNotAuthorized
	}
	return nil
}

func (service *Service) validateDuration(duration time.Duration) error {
	if duration < service.configuration.MinimumDuration || duration > service.configuration.MaximumDuration {
		return ErrDurationOutOfBounds
	}
	return nil
}

func (service *Service) validateActor(actor Actor) error {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return errors.New("authenticated actor is invalid")
	}
	return nil
}

func (service *Service) isProtected(address netip.Addr) bool {
	if address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsPrivate() || sharedAddressSpace.Contains(address) {
		return true
	}
	for _, prefix := range service.configuration.ProtectedPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	for _, prefix := range service.configuration.TrustedProxyPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func containsAllowEntry(entries []store.AllowEntry, address netip.Addr) bool {
	for _, entry := range entries {
		prefix, err := parsePrefix(entry.CIDR)
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func parseHostPrefix(value string) (netip.Prefix, error) {
	prefix, err := parsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	if prefix.Bits() != prefix.Addr().BitLen() {
		return netip.Prefix{}, ErrNonHostPrefix
	}
	return prefix, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, ErrInvalidTarget
	}
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix != prefix.Masked() {
		return netip.Prefix{}, ErrInvalidTarget
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() != 128 {
			return netip.Prefix{}, ErrInvalidTarget
		}
		address := prefix.Addr().Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	return prefix, nil
}

func validateReason(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxReasonLength || strings.ContainsRune(value, '\x00') {
		return "", ErrInvalidReason
	}
	return value, nil
}

func familyFor(address netip.Addr) int {
	if address.Is4() {
		return 4
	}
	return 6
}

func (service *Service) audit(actor Actor, at time.Time, operation, targetType, targetID, reason string, before, after any, requestID string) (store.AuditRecord, error) {
	id, err := service.newID()
	if err != nil {
		return store.AuditRecord{}, fmt.Errorf("create audit identifier: %w", err)
	}
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(after)
	return store.AuditRecord{
		ID:          id,
		OccurredAt:  at,
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   operation,
		TargetType:  targetType,
		TargetID:    targetID,
		Reason:      reason,
		BeforeJSON:  boundedJSON(beforeJSON),
		AfterJSON:   boundedJSON(afterJSON),
		RequestID:   requestID,
	}, nil
}

func stableFailure(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 512 {
		return message[:512]
	}
	return message
}

func boundedJSON(value []byte) string {
	if len(value) == 0 || len(value) > 4096 {
		return ""
	}
	return string(value)
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}
