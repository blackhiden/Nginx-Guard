package threatintel

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReloadLoadsCanonicalExpiringIndicatorsAndMatchesByContainment(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	contents := strings.Join([]string{
		`{"indicator":"203.0.113.8","source":"reviewed-feed","expires_at":"2026-12-07T13:00:00Z"}`,
		`{"indicator":"2001:db8::/32","source":"ipv6-feed","expires_at":"2026-12-07T14:00:00Z"}`,
		`{"indicator":"203.0.113.0/24","source":"reviewed-feed","expires_at":"2026-12-07T11:00:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := New(Config{Enabled: true, Path: path, MaxIndicators: 10, MaxRecordBytes: 1024}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}

	status := store.Status()
	if status.State != "ready" || status.IndicatorCount != 2 || status.LoadedAt == nil {
		t.Fatalf("status = %#v, want two active indicators", status)
	}
	matches := store.Match(netip.MustParseAddr("203.0.113.8"), now)
	if len(matches) != 1 || matches[0].Indicator != "203.0.113.8/32" || matches[0].Source != "reviewed-feed" {
		t.Fatalf("matches = %#v, want canonical IPv4 match", matches)
	}
	if matches[0].ExpiresAt.Format(time.RFC3339) != "2026-12-07T13:00:00Z" {
		t.Fatalf("match expiry = %s", matches[0].ExpiresAt)
	}
	if got := store.Match(netip.MustParseAddr("2001:db8::42"), now); len(got) != 1 || got[0].Indicator != "2001:db8::/32" {
		t.Fatalf("IPv6 matches = %#v", got)
	}
	if got := store.Match(netip.MustParseAddr("198.51.100.4"), now); len(got) != 0 {
		t.Fatalf("unmatched address returned %#v", got)
	}
}

func TestReloadMergesDuplicateIndicatorsUsingLatestExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	contents := "{" +
		`"indicator":"203.0.113.8","source":"feed","expires_at":"2026-12-07T13:00:00Z"` + "}\n{" +
		`"indicator":"203.0.113.8/32","source":"feed","expires_at":"2026-12-07T14:00:00Z"` + "}\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := New(Config{Enabled: true, Path: path, MaxIndicators: 10, MaxRecordBytes: 1024}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	if status := store.Status(); status.IndicatorCount != 1 {
		t.Fatalf("status = %#v, want duplicate collapsed", status)
	}
	matches := store.Match(netip.MustParseAddr("203.0.113.8"), now)
	if len(matches) != 1 || !matches[0].ExpiresAt.Equal(time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)) {
		t.Fatalf("matches = %#v, want latest expiry", matches)
	}
}

func TestReloadRejectsInvalidFeedAndRetainsPreviousSnapshot(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	valid := `{"indicator":"203.0.113.8","source":"feed","expires_at":"2026-12-07T13:00:00Z"}` + "\n"
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := New(Config{Enabled: true, Path: path, MaxIndicators: 10, MaxRecordBytes: 1024}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"indicator":"not-an-ip","source":"feed","expires_at":"2026-12-07T13:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err == nil {
		t.Fatal("Reload() accepted invalid feed")
	}
	if matches := store.Match(netip.MustParseAddr("203.0.113.8"), now); len(matches) != 1 {
		t.Fatalf("previous snapshot was not retained: %#v", matches)
	}
	if status := store.Status(); status.State != "degraded" || !strings.Contains(status.Detail, "previous snapshot") {
		t.Fatalf("status = %#v, want degraded retained snapshot", status)
	}
}

func TestReloadRejectsExpiredOnlyAndBoundsMatches(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	if err := os.WriteFile(path, []byte(`{"indicator":"203.0.113.8","source":"feed","expires_at":"2026-12-07T11:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := New(Config{Enabled: true, Path: path, MaxIndicators: 20, MaxRecordBytes: 1024}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err == nil {
		t.Fatal("Reload() accepted expired-only feed")
	}

	lines := make([]string, 0, 20)
	for index := 0; index < 20; index++ {
		lines = append(lines, `{"indicator":"203.0.113.8/32","source":"feed-`+string(rune('a'+index))+`","expires_at":"2026-12-07T13:00:00Z"}`)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	if matches := store.Match(netip.MustParseAddr("203.0.113.8"), now); len(matches) != maxMatches {
		t.Fatalf("matches = %d, want bounded %d", len(matches), maxMatches)
	}
}

func TestNewDisabledStoreDoesNotReadOrRequirePath(t *testing.T) {
	t.Parallel()

	store, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status := store.Status(); status.State != "disabled" || status.Enabled {
		t.Fatalf("status = %#v, want disabled", status)
	}
}

func TestStatusMarksExpiredSnapshotDegraded(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "feed.jsonl")
	if err := os.WriteFile(path, []byte(`{"indicator":"203.0.113.8","source":"feed","expires_at":"2026-12-07T13:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	clockNow := now
	store, err := New(Config{Enabled: true, Path: path, MaxIndicators: 10, MaxRecordBytes: 1024}, func() time.Time { return clockNow })
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reload(); err != nil {
		t.Fatal(err)
	}
	clockNow = now.Add(2 * time.Hour)
	status := store.Status()
	if status.State != "degraded" || status.IndicatorCount != 0 {
		t.Fatalf("status = %#v, want expired degraded snapshot", status)
	}
}
