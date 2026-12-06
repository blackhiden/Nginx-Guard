package aggregate

import (
	"net/netip"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/event"
)

func TestAggregatorUsesHalfOpenWindowAndExpiresInactiveKeys(t *testing.T) {
	t.Parallel()
	aggregator, err := New(Config{MaxTrackedKeys: 2, MaxEventsPerKey: 10, MaxPathsPerSnapshot: 2})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for _, second := range []int{0, 1, 10} {
		if _, err := aggregator.Add(testEvent(base.Add(time.Duration(second)*time.Second), "one", "api.example", "203.0.113.10", "/"), ScopeHost, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := aggregator.Add(testEvent(base.Add(10*time.Second), "one", "api.example", "203.0.113.10", "/next"), ScopeHost, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.RequestCount != 3 || snapshot.UniquePaths != 2 {
		t.Fatalf("snapshot = %#v, want three events after excluding left boundary", snapshot)
	}
	if removed := aggregator.Expire(base.Add(20*time.Second), 10*time.Second); removed != 1 {
		t.Fatalf("Expire() = %d, want 1", removed)
	}
}

func TestAggregatorBoundsPathsEventsAndKeysWithDeterministicEviction(t *testing.T) {
	t.Parallel()
	aggregator, err := New(Config{MaxTrackedKeys: 2, MaxEventsPerKey: 2, MaxPathsPerSnapshot: 1})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for index, address := range []string{"203.0.113.2", "203.0.113.1", "203.0.113.3"} {
		_, err := aggregator.Add(testEvent(base.Add(time.Duration(index)*time.Second), "one", "", address, "/"), ScopeHost, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := aggregator.Add(testEvent(base.Add(3*time.Second), "one", "", "203.0.113.3", "/one"), ScopeHost, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.PathLimitReached || snapshot.UniquePaths != 1 {
		t.Fatalf("snapshot = %#v, want bounded path accounting", snapshot)
	}
	stats := aggregator.Stats()
	if stats.TrackedKeys != 2 || stats.EvictedKeysTotal != 1 {
		t.Fatalf("Stats() = %#v, want one bounded key eviction", stats)
	}
}

func TestAggregatorHostScopeCombinesConfiguredSources(t *testing.T) {
	t.Parallel()
	aggregator, err := New(Config{MaxTrackedKeys: 2, MaxEventsPerKey: 10, MaxPathsPerSnapshot: 10})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	if _, err := aggregator.Add(testEvent(base, "first", "one.example", "203.0.113.10", "/one"), ScopeHost, time.Minute); err != nil {
		t.Fatal(err)
	}
	snapshot, err := aggregator.Add(testEvent(base.Add(time.Second), "second", "two.example", "203.0.113.10", "/two"), ScopeHost, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.RequestCount != 2 || snapshot.SourceID != "second" {
		t.Fatalf("host snapshot = %#v, want cross-source count and triggering source", snapshot)
	}
}

func testEvent(at time.Time, source, vhost, address, path string) event.Event {
	return event.Event{OccurredAt: at, SourceID: source, VHost: vhost, ClientIP: netip.MustParseAddr(address), URIPath: path, Method: "GET", Status: 200}
}
