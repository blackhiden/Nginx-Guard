package mitigation

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/store"
	sqlitestore "github.com/nginx-guard/nginx-guard/internal/store/sqlite"
)

func TestSQLiteBackedRecoveryReappliesUnexpiredManualBlockAfterRestart(t *testing.T) {
	t.Parallel()

	context := context.Background()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	database, err := sqlitestore.Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := sqlitestore.NewRepositories(database)
	plan := recoveryPlan(t)
	firstMutator := &recordingMutator{}
	first, err := NewService(recoveryConfig(), repositories.Bans, repositories.Allows, repositories.Firewalls, firstMutator, plan)
	if err != nil {
		t.Fatal(err)
	}
	first.now = func() time.Time { return now }
	if _, err := first.AuthorizePlan(context, testActor, "authorize"); err != nil {
		t.Fatalf("AuthorizePlan() returned an error: %v", err)
	}
	created, err := first.Add(context, AddRequest{Target: "203.0.113.8", Duration: time.Hour, Reason: "incident", Actor: testActor})
	if err != nil {
		t.Fatalf("Add() returned an error: %v", err)
	}
	if created.State != store.BanStateActive || len(firstMutator.changes) != 1 {
		t.Fatalf("initial block = %#v, changes = %#v", created, firstMutator.changes)
	}

	secondMutator := &recordingMutator{}
	second, err := NewService(recoveryConfig(), repositories.Bans, repositories.Allows, repositories.Firewalls, secondMutator, plan)
	if err != nil {
		t.Fatal(err)
	}
	second.now = func() time.Time { return now.Add(time.Minute) }
	if err := second.Recover(context, Actor{ID: "daemon"}); err != nil {
		t.Fatalf("Recover() after reopening durable state returned an error: %v", err)
	}
	if len(secondMutator.changes) != 1 || secondMutator.changes[0].Operation != firewall.MutationAdd || secondMutator.changes[0].Elements[0].Address.String() != "203.0.113.8" {
		t.Fatalf("recovery changes = %#v", secondMutator.changes)
	}
	current, err := repositories.Bans.FindCurrent(context, 4, "203.0.113.8/32")
	if err != nil || current.State != store.BanStateActive {
		t.Fatalf("recovered durable ban = %#v, %v", current, err)
	}
}

func TestSQLiteBackedRecoveryExpiresElapsedBlockWithoutMutation(t *testing.T) {
	t.Parallel()

	context := context.Background()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	database, err := sqlitestore.Open(context, filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	repositories := sqlitestore.NewRepositories(database)
	ban := store.Ban{ID: "expired", Family: 6, CIDR: "2001:db8::8/128", Origin: store.BanOriginManual, ReasonCode: ReasonManualOperatorRequest, ReasonText: "incident", CreatedBy: "local:1000", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour), UpdatedAt: now.Add(-2 * time.Hour)}
	if err := repositories.Bans.CreatePending(context, ban, store.AuditRecord{ID: "audit-pending", OccurredAt: ban.CreatedAt, Actor: "local:1000", Operation: "block.create.pending", TargetType: "ban", TargetID: ban.ID}); err != nil {
		t.Fatal(err)
	}
	if err := repositories.Bans.MarkActive(context, ban.ID, ban.CreatedAt.Add(time.Second), store.AuditRecord{ID: "audit-active", OccurredAt: ban.CreatedAt, Actor: "local:1000", Operation: "block.create.active", TargetType: "ban", TargetID: ban.ID}); err != nil {
		t.Fatal(err)
	}
	mutator := &recordingMutator{}
	service, err := NewService(recoveryConfig(), repositories.Bans, repositories.Allows, repositories.Firewalls, mutator, recoveryPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	if err := service.Recover(context, Actor{ID: "daemon"}); err != nil {
		t.Fatalf("Recover() returned an error: %v", err)
	}
	if len(mutator.changes) != 0 {
		t.Fatalf("expired recovery mutations = %#v, want none", mutator.changes)
	}
	blocks, err := repositories.Bans.List(context, store.BanFilter{Limit: 10})
	if err != nil || len(blocks) != 1 || blocks[0].State != store.BanStateExpired {
		t.Fatalf("expired durable block = %#v, %v", blocks, err)
	}
}

func recoveryConfig() Config {
	return Config{MinimumDuration: time.Minute, MaximumDuration: 24 * time.Hour, MaximumActiveBans: 10, EnabledDirectSources: 1}
}

func recoveryPlan(t *testing.T) firewall.Plan {
	t.Helper()
	plan, err := firewall.NewPlan(firewall.PlanInput{TableName: firewall.DedicatedTableName, ChainName: "input", Integration: firewall.IntegrationManagedBaseChain, Hook: firewall.HookInput, Priority: -10, IPv4SetName: "blocked_v4", IPv6SetName: "blocked_v6", DefaultTimeout: time.Hour, MaximumElements: 16, EligibleDirectSources: 1})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}
