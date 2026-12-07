package mitigation

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestServiceRejectsUnsafeManualBlockBeforePersistenceOrMutation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		request AddRequest
		setup   func(*memoryAllowStore, *memoryAuthorizationStore)
		want    error
	}{
		{name: "malformed target", request: validAddRequest("not-an-address"), want: ErrInvalidTarget},
		{name: "non-host IPv4 prefix", request: validAddRequest("203.0.113.0/24"), want: ErrNonHostPrefix},
		{name: "non-host IPv6 prefix", request: validAddRequest("2001:db8::/64"), want: ErrNonHostPrefix},
		{name: "loopback", request: validAddRequest("127.0.0.1"), want: ErrProtectedTarget},
		{name: "unspecified", request: validAddRequest("0.0.0.0"), want: ErrProtectedTarget},
		{name: "multicast", request: validAddRequest("224.0.0.1"), want: ErrProtectedTarget},
		{name: "shared internal range", request: validAddRequest("100.64.0.8"), want: ErrProtectedTarget},
		{name: "link local", request: validAddRequest("fe80::1"), want: ErrProtectedTarget},
		{name: "private", request: validAddRequest("10.1.2.3"), want: ErrProtectedTarget},
		{name: "configured protected", request: validAddRequest("203.0.113.4"), want: ErrProtectedTarget},
		{name: "trusted proxy", request: validAddRequest("198.51.100.3"), want: ErrProtectedTarget},
		{
			name:    "allowlisted",
			request: validAddRequest("2001:db8::8"),
			setup: func(allows *memoryAllowStore, _ *memoryAuthorizationStore) {
				allows.entries = []store.AllowEntry{{Family: 6, CIDR: "2001:db8::/64"}}
			},
			want: ErrAllowlistedTarget,
		},
		{name: "too short", request: AddRequest{Target: "203.0.113.8", Duration: 30 * time.Second, Reason: "incident", Actor: testActor}, want: ErrDurationOutOfBounds},
		{name: "too long", request: AddRequest{Target: "203.0.113.8", Duration: 3 * time.Hour, Reason: "incident", Actor: testActor}, want: ErrDurationOutOfBounds},
		{name: "missing reason", request: AddRequest{Target: "203.0.113.8", Duration: time.Minute, Actor: testActor}, want: ErrInvalidReason},
		{name: "unapproved plan", request: validAddRequest("203.0.113.8"), want: ErrPlanNotAuthorized},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			bans := &memoryBanStore{}
			allows := &memoryAllowStore{}
			authorizations := &memoryAuthorizationStore{}
			if test.setup != nil {
				test.setup(allows, authorizations)
			}
			service := newTestService(t, bans, allows, authorizations, &recordingMutator{})
			_, err := service.Add(context.Background(), test.request)
			if !errors.Is(err, test.want) {
				t.Fatalf("Add() error = %v, want %v", err, test.want)
			}
			if len(bans.bans) != 0 {
				t.Fatalf("unsafe Add() persisted bans: %#v", bans.bans)
			}
		})
	}
}

func TestServiceAppliesConfirmedStatesAndPreventsDuplicates(t *testing.T) {
	t.Parallel()

	bans := &memoryBanStore{}
	allows := &memoryAllowStore{}
	authorizations := &memoryAuthorizationStore{}
	mutator := &recordingMutator{}
	service := newTestService(t, bans, allows, authorizations, mutator)
	if _, err := service.AuthorizePlan(context.Background(), testActor, "request-authorize"); err != nil {
		t.Fatalf("AuthorizePlan() returned an error: %v", err)
	}
	created, err := service.Add(context.Background(), validAddRequest("203.0.113.8"))
	if err != nil {
		t.Fatalf("Add() returned an error: %v", err)
	}
	if created.State != store.BanStateActive || created.AppliedAt.IsZero() {
		t.Fatalf("created ban = %#v, want confirmed active state", created)
	}
	if len(mutator.changes) != 1 || mutator.changes[0].Operation != firewall.MutationAdd || !mutator.changes[0].Elements[0].Address.Is4() {
		t.Fatalf("mutations = %#v, want one IPv4 add", mutator.changes)
	}
	if _, err := service.Add(context.Background(), validAddRequest("203.0.113.8/32")); !errors.Is(err, ErrDuplicateBlock) {
		t.Fatalf("duplicate Add() error = %v, want duplicate block", err)
	}
	removed, err := service.Remove(context.Background(), RemoveRequest{Target: "203.0.113.8", Reason: "incident resolved", Actor: testActor})
	if err != nil {
		t.Fatalf("Remove() returned an error: %v", err)
	}
	if removed.State != store.BanStateRevoked || removed.RevokedAt.IsZero() {
		t.Fatalf("removed ban = %#v, want revoked state", removed)
	}
	if len(mutator.changes) != 2 || mutator.changes[1].Operation != firewall.MutationRemove {
		t.Fatalf("mutations = %#v, want a remove after add", mutator.changes)
	}
}

func TestServiceRecordsFailureWithoutClaimingFirewallSuccess(t *testing.T) {
	t.Parallel()

	bans := &memoryBanStore{}
	service := newTestService(t, bans, &memoryAllowStore{}, &memoryAuthorizationStore{}, &recordingMutator{err: errors.New("kernel refused element")})
	if _, err := service.AuthorizePlan(context.Background(), testActor, "request-authorize"); err != nil {
		t.Fatal(err)
	}
	ban, err := service.Add(context.Background(), validAddRequest("2001:db8::8"))
	if err == nil || ban.State != store.BanStateFailed || ban.NFTSyncError == "" {
		t.Fatalf("Add() = %#v, %v; want failed state and mutation error", ban, err)
	}
	if current := bans.bans[ban.ID]; current.State != store.BanStateFailed {
		t.Fatalf("durable state = %#v, want failed", current)
	}
}

func TestServiceRecoveryConfirmsPendingAndKeepsActiveIdempotent(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	bans := &memoryBanStore{bans: map[string]store.Ban{
		"pending": {ID: "pending", Family: 4, CIDR: "203.0.113.8/32", State: store.BanStatePending, ExpiresAt: now.Add(time.Hour)},
		"active":  {ID: "active", Family: 6, CIDR: "2001:db8::8/128", State: store.BanStateActive, ExpiresAt: now.Add(time.Hour)},
		"expired": {ID: "expired", Family: 4, CIDR: "203.0.113.9/32", State: store.BanStateActive, ExpiresAt: now.Add(-time.Minute)},
	}}
	mutator := &recordingMutator{}
	service := newTestService(t, bans, &memoryAllowStore{}, &memoryAuthorizationStore{}, mutator)
	service.now = func() time.Time { return now }
	if _, err := service.AuthorizePlan(context.Background(), testActor, "request-authorize"); err != nil {
		t.Fatal(err)
	}
	if err := service.Recover(context.Background(), testActor); err != nil {
		t.Fatalf("Recover() returned an error: %v", err)
	}
	if bans.bans["pending"].State != store.BanStateActive || bans.bans["expired"].State != store.BanStateExpired {
		t.Fatalf("recovered bans = %#v", bans.bans)
	}
	if len(mutator.changes) != 2 {
		t.Fatalf("recovery mutations = %#v, want pending and active unexpired blocks", mutator.changes)
	}
}

func TestServiceAllowsCanonicalPrefixExemptionsButNeverCreatesABlockOnRemoval(t *testing.T) {
	t.Parallel()

	bans := &memoryBanStore{}
	allows := &memoryAllowStore{}
	service := newTestService(t, bans, allows, &memoryAuthorizationStore{}, &recordingMutator{})
	entry, err := service.AddAllow(context.Background(), AllowRequest{Target: "2001:db8::/64", Reason: "monitoring range", Actor: testActor})
	if err != nil || entry.CIDR != "2001:db8::/64" {
		t.Fatalf("AddAllow() = %#v, %v", entry, err)
	}
	if err := service.RemoveAllow(context.Background(), AllowRequest{Target: "2001:db8::/64", Reason: "monitoring retired", Actor: testActor}); err != nil {
		t.Fatalf("RemoveAllow() returned an error: %v", err)
	}
	if len(bans.bans) != 0 {
		t.Fatalf("allow removal created a block: %#v", bans.bans)
	}
}

func TestServiceAppliesAutomaticBatchOnlyForEligibleDirectSources(t *testing.T) {
	t.Parallel()

	bans := &memoryBanStore{}
	mutator := &recordingMutator{}
	service := newTestService(t, bans, &memoryAllowStore{}, &memoryAuthorizationStore{}, mutator)
	if _, err := service.AuthorizePlan(context.Background(), testActor, "authorize"); err != nil {
		t.Fatal(err)
	}
	results := service.ApplyAutomaticBatch(context.Background(), []AutomaticRequest{
		{DecisionID: "eligible", Target: "203.0.113.8", Duration: time.Minute, Reason: "two independent signals", SourceID: "nginx-main", PolicyVersionID: "policy-1", Actor: Actor{ID: "daemon"}, SourceEligible: true, PeerMatchesClient: true, MultipleSignals: true},
		{DecisionID: "proxied", Target: "203.0.113.9", Duration: time.Minute, Reason: "proxy recommendation", SourceID: "nginx-proxy", Actor: Actor{ID: "daemon"}, SourceEligible: false, PeerMatchesClient: false, MultipleSignals: true},
	})
	if len(results) != 2 {
		t.Fatalf("automatic results = %#v", results)
	}
	if !results[0].Applied || results[0].Ban.State != store.BanStateActive {
		t.Fatalf("eligible result = %#v, want active confirmed block", results[0])
	}
	if !errors.Is(results[1].Err, ErrAutomaticIneligible) || results[1].Eligibility != "ineligible" {
		t.Fatalf("ineligible result = %#v", results[1])
	}
	if len(mutator.changes) != 1 || len(mutator.changes[0].Elements) != 1 {
		t.Fatalf("automatic firewall changes = %#v, want one batched eligible element", mutator.changes)
	}
}

func TestAutomaticDurationEscalationStopsAtConfiguredCeiling(t *testing.T) {
	t.Parallel()

	if got := automaticDuration(time.Minute, 10*time.Minute, 0); got != time.Minute {
		t.Fatalf("first automatic duration = %s", got)
	}
	if got := automaticDuration(time.Minute, 10*time.Minute, 2); got != 4*time.Minute {
		t.Fatalf("escalated automatic duration = %s, want 4m", got)
	}
	if got := automaticDuration(time.Minute, 10*time.Minute, 8); got != 10*time.Minute {
		t.Fatalf("capped automatic duration = %s, want 10m", got)
	}
}

func TestSimulationDoesNotPersistOrMutate(t *testing.T) {
	t.Parallel()

	bans := &memoryBanStore{}
	mutator := &recordingMutator{}
	service := newTestService(t, bans, &memoryAllowStore{}, &memoryAuthorizationStore{}, mutator)
	results := service.SimulateAutomaticBatch(context.Background(), []AutomaticRequest{{
		DecisionID: "simulation", Target: "203.0.113.8", Duration: time.Minute, ReasonCode: "recommendation_threshold_met", Reason: "two independent signals", SourceID: "nginx-main", Actor: Actor{ID: "simulation"}, SourceEligible: true, PeerMatchesClient: true, MultipleSignals: true,
	}})
	if len(results) != 1 || results[0].Eligibility != "eligible" {
		t.Fatalf("simulation results = %#v", results)
	}
	if results[0].Ban.ID != "" || len(bans.bans) != 0 || len(mutator.changes) != 0 {
		t.Fatalf("simulation changed durable or firewall state: result=%#v bans=%#v mutations=%#v", results[0], bans.bans, mutator.changes)
	}
}

func TestAutomaticRollbackRevokesOnlyActiveAutomaticBlocks(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	bans := &memoryBanStore{bans: map[string]store.Ban{
		"automatic": {ID: "automatic", Family: 4, CIDR: "203.0.113.8/32", State: store.BanStateActive, Origin: store.BanOriginAutomatic, ExpiresAt: now.Add(time.Hour)},
		"manual":    {ID: "manual", Family: 4, CIDR: "203.0.113.9/32", State: store.BanStateActive, Origin: store.BanOriginManual, ExpiresAt: now.Add(time.Hour)},
	}}
	mutator := &recordingMutator{}
	service := newTestService(t, bans, &memoryAllowStore{}, &memoryAuthorizationStore{}, mutator)
	if _, err := service.AuthorizePlan(context.Background(), testActor, "authorize"); err != nil {
		t.Fatal(err)
	}
	rolledBack, err := service.RollbackAutomatic(context.Background(), testActor, "rollback")
	if err != nil {
		t.Fatalf("RollbackAutomatic() returned an error: %v", err)
	}
	if len(rolledBack) != 1 || rolledBack[0].ID != "automatic" || bans.bans["automatic"].State != store.BanStateRevoked || bans.bans["manual"].State != store.BanStateActive {
		t.Fatalf("rollback result=%#v bans=%#v", rolledBack, bans.bans)
	}
	if len(mutator.changes) != 1 || len(mutator.changes[0].Elements) != 1 || mutator.changes[0].Operation != firewall.MutationRemove {
		t.Fatalf("rollback mutation=%#v", mutator.changes)
	}
}

var testActor = Actor{ID: "local:1000"}

func validAddRequest(target string) AddRequest {
	return AddRequest{Target: target, Duration: time.Minute, Reason: "validated incident", Actor: testActor}
}

func newTestService(t *testing.T, bans *memoryBanStore, allows *memoryAllowStore, authorizations *memoryAuthorizationStore, mutator *recordingMutator) *Service {
	t.Helper()
	plan := testPlan(t)
	service, err := NewService(Config{
		MinimumDuration:      time.Minute,
		MaximumDuration:      2 * time.Hour,
		MaximumActiveBans:    2,
		ProtectedPrefixes:    []netip.Prefix{netip.MustParsePrefix("203.0.113.4/32")},
		TrustedProxyPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		EnabledDirectSources: 1,
	}, bans, allows, authorizations, mutator, plan)
	if err != nil {
		t.Fatal(err)
	}
	sequence := 0
	service.newID = func() (string, error) {
		sequence++
		return "id-" + string(rune('a'+sequence)), nil
	}
	return service
}

func testPlan(t *testing.T) firewall.Plan {
	t.Helper()
	plan, err := firewall.NewPlan(firewall.PlanInput{
		TableName:             firewall.DedicatedTableName,
		ChainName:             "input",
		Integration:           firewall.IntegrationManagedBaseChain,
		Hook:                  firewall.HookInput,
		Priority:              -10,
		IPv4SetName:           "blocked_v4",
		IPv6SetName:           "blocked_v6",
		DefaultTimeout:        time.Hour,
		MaximumElements:       16,
		EligibleDirectSources: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

type recordingMutator struct {
	changes []firewall.Change
	err     error
}

func (mutator *recordingMutator) Mutate(_ context.Context, _ firewall.Plan, change firewall.Change) error {
	mutator.changes = append(mutator.changes, change)
	return mutator.err
}

type memoryAuthorizationStore struct {
	fingerprints map[string]bool
}

func (repository *memoryAuthorizationStore) Authorize(_ context.Context, authorization store.FirewallAuthorization, _ store.AuditRecord) error {
	if repository.fingerprints == nil {
		repository.fingerprints = make(map[string]bool)
	}
	repository.fingerprints[authorization.PlanFingerprint] = true
	return nil
}

func (repository *memoryAuthorizationStore) IsAuthorized(_ context.Context, fingerprint string) (bool, error) {
	return repository.fingerprints[fingerprint], nil
}

type memoryAllowStore struct {
	entries []store.AllowEntry
}

func (repository *memoryAllowStore) Create(_ context.Context, entry store.AllowEntry, _ store.AuditRecord) error {
	for _, existing := range repository.entries {
		if existing.Family == entry.Family && existing.CIDR == entry.CIDR {
			return store.ErrConflict
		}
	}
	repository.entries = append(repository.entries, entry)
	return nil
}

func (repository *memoryAllowStore) Remove(_ context.Context, family int, cidr string, _ store.AuditRecord) error {
	for index, entry := range repository.entries {
		if entry.Family == family && entry.CIDR == cidr {
			repository.entries = append(repository.entries[:index], repository.entries[index+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (repository *memoryAllowStore) List(context.Context) ([]store.AllowEntry, error) {
	entries := append([]store.AllowEntry(nil), repository.entries...)
	sort.Slice(entries, func(left, right int) bool { return entries[left].CIDR < entries[right].CIDR })
	return entries, nil
}

type memoryBanStore struct {
	bans map[string]store.Ban
}

func (repository *memoryBanStore) CreatePending(_ context.Context, ban store.Ban, _ store.AuditRecord) error {
	if repository.bans == nil {
		repository.bans = make(map[string]store.Ban)
	}
	for _, existing := range repository.bans {
		if existing.Family == ban.Family && existing.CIDR == ban.CIDR && (existing.State == store.BanStatePending || existing.State == store.BanStateActive) {
			return store.ErrConflict
		}
	}
	repository.bans[ban.ID] = ban
	return nil
}

func (repository *memoryBanStore) CreatePendingWithinLimit(context context.Context, ban store.Ban, maximum int, audit store.AuditRecord) error {
	active, err := repository.CountDesiredActive(context, ban.CreatedAt)
	if err != nil {
		return err
	}
	if active >= maximum {
		return store.ErrCapacity
	}
	return repository.CreatePending(context, ban, audit)
}

func (repository *memoryBanStore) MarkActive(_ context.Context, id string, at time.Time, _ store.AuditRecord) error {
	ban, exists := repository.bans[id]
	if !exists || ban.State != store.BanStatePending {
		return store.ErrConflict
	}
	ban.State = store.BanStateActive
	ban.AppliedAt = at
	repository.bans[id] = ban
	return nil
}

func (repository *memoryBanStore) MarkFailed(_ context.Context, id, failure string, _ time.Time, _ store.AuditRecord) error {
	ban, exists := repository.bans[id]
	if !exists || ban.State != store.BanStatePending {
		return store.ErrConflict
	}
	ban.State = store.BanStateFailed
	ban.NFTSyncError = failure
	repository.bans[id] = ban
	return nil
}

func (repository *memoryBanStore) MarkRevoked(_ context.Context, id string, at time.Time, _ store.AuditRecord) error {
	ban, exists := repository.bans[id]
	if !exists || ban.State != store.BanStateActive {
		return store.ErrConflict
	}
	ban.State = store.BanStateRevoked
	ban.RevokedAt = at
	repository.bans[id] = ban
	return nil
}

func (repository *memoryBanStore) MarkExpiredBefore(_ context.Context, at time.Time) error {
	for id, ban := range repository.bans {
		if (ban.State == store.BanStatePending || ban.State == store.BanStateActive) && !ban.ExpiresAt.After(at) {
			ban.State = store.BanStateExpired
			repository.bans[id] = ban
		}
	}
	return nil
}

func (repository *memoryBanStore) RecordSyncError(_ context.Context, id, failure string, _ time.Time, _ store.AuditRecord) error {
	ban, exists := repository.bans[id]
	if !exists || ban.State != store.BanStateActive {
		return store.ErrConflict
	}
	ban.NFTSyncError = failure
	repository.bans[id] = ban
	return nil
}

func (repository *memoryBanStore) FindCurrent(_ context.Context, family int, cidr string) (store.Ban, error) {
	for _, ban := range repository.bans {
		if ban.Family == family && ban.CIDR == cidr && (ban.State == store.BanStatePending || ban.State == store.BanStateActive) {
			return ban, nil
		}
	}
	return store.Ban{}, store.ErrNotFound
}

func (repository *memoryBanStore) List(_ context.Context, filter store.BanFilter) ([]store.Ban, error) {
	result := make([]store.Ban, 0, len(repository.bans))
	for _, ban := range repository.bans {
		if filter.Origin != "" && ban.Origin != filter.Origin {
			continue
		}
		if len(filter.States) > 0 {
			matchesState := false
			for _, state := range filter.States {
				if ban.State == state {
					matchesState = true
					break
				}
			}
			if !matchesState {
				continue
			}
		}
		if filter.Target != "" && ban.CIDR != filter.Target {
			continue
		}
		result = append(result, ban)
	}
	return result, nil
}

func (repository *memoryBanStore) ListDesiredActive(_ context.Context, at time.Time) ([]store.Ban, error) {
	result := make([]store.Ban, 0)
	for _, ban := range repository.bans {
		if (ban.State == store.BanStatePending || ban.State == store.BanStateActive) && ban.ExpiresAt.After(at) {
			result = append(result, ban)
		}
	}
	return result, nil
}

func (repository *memoryBanStore) CountDesiredActive(_ context.Context, at time.Time) (int, error) {
	count := 0
	for _, ban := range repository.bans {
		if (ban.State == store.BanStatePending || ban.State == store.BanStateActive) && ban.ExpiresAt.After(at) {
			count++
		}
	}
	return count, nil
}
