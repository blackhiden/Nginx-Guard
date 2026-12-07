package metrics

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestRenderUsesOnlyBoundedOperationalLabels(t *testing.T) {
	var output strings.Builder
	err := Render(&output, Snapshot{
		DatabaseState:      "ready",
		Readiness:          Readiness{Ready: false, Code: "firewall_ownership_ambiguous"},
		EventsTotal:        map[string]uint64{"nginx-main": 3},
		InvalidEventsTotal: map[InvalidEventLabel]uint64{{Source: "nginx-main", Reason: "invalid_json"}: 1},
		DecisionsTotal:     map[DecisionLabel]uint64{{Action: "recommend_block", Reason: "recommendation_threshold_met"}: 1},
		ActiveBlocks:       map[string]int{"ipv4": 2, "ipv6": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	contents := output.String()
	for _, forbidden := range []string{"203.0.113.8", "/admin/login", "User-Agent", "cookie", "session"} {
		if strings.Contains(contents, forbidden) {
			t.Fatalf("metrics contain forbidden value %q: %s", forbidden, contents)
		}
	}
	for _, expected := range []string{
		`nginx_guard_events_total{source="nginx-main"} 3`,
		`nginx_guard_events_invalid_total{source="nginx-main",reason="invalid_json"} 1`,
		`nginx_guard_decisions_total{action="recommend_block",reason="recommendation_threshold_met"} 1`,
		`nginx_guard_active_blocks{family="ipv4"} 2`,
	} {
		if !strings.Contains(contents, expected) {
			t.Fatalf("metrics missing %q: %s", expected, contents)
		}
	}
}

type testProvider struct {
	ready bool
}

func (provider testProvider) MetricsSnapshot(context.Context) Snapshot {
	return Snapshot{DatabaseState: "ready", Readiness: Readiness{Ready: provider.ready, Code: "ready"}}
}

func (provider testProvider) Readiness(context.Context) Readiness {
	return Readiness{Ready: provider.ready, Code: "ready"}
}

func TestOperationalHandlerDistinguishesLivenessAndReadiness(t *testing.T) {
	provider := testProvider{ready: false}
	server, err := NewServer("127.0.0.1:0", provider)
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve() }()
	t.Cleanup(func() {
		_ = server.Shutdown(context.Background())
		<-serveDone
	})
	address := "http://" + server.listener.Addr().String()

	liveness, err := http.Get(address + "/livez")
	if err != nil {
		t.Fatal(err)
	}
	liveness.Body.Close()
	if liveness.StatusCode != http.StatusOK {
		t.Fatalf("liveness status = %d", liveness.StatusCode)
	}
	readiness, err := http.Get(address + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	readiness.Body.Close()
	if readiness.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readiness status = %d", readiness.StatusCode)
	}
}
