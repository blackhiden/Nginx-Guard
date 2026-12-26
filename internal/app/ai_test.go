package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

func TestUpdateRuntimeSettingsPersistsAISettingsWithoutExposingKey(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	baseUpdate := RuntimeSettingsUpdate{
		Ingestion: IngestionSettingsView{QueueCapacity: 128, MaxRecordBytes: 65536, PollIntervalMS: 100, RecentEvents: 50},
		Sources:   []SourceSettingsView{{ID: "nginx-main", Path: "/tmp/nginx-guard/access.json", Enabled: true, Topology: "direct"}},
	}
	baseUpdate.AI = AISettingsUpdate{
		Enabled:        true,
		BaseURL:        "https://api.openai.com/v1",
		Model:          "gpt-4o-mini",
		APIKey:         "sk-secret-value",
		TimeoutSeconds: 15,
		MaxTokens:      256,
		TriggerScore:   55,
	}
	updated, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-ai-1")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	if !updated.AI.Enabled || updated.AI.BaseURL != "https://api.openai.com/v1" || updated.AI.Model != "gpt-4o-mini" {
		t.Fatalf("updated AI settings = %#v, want enabled OpenAI-compatible endpoint", updated.AI)
	}
	if !updated.AI.APIKeySet || updated.AI.TimeoutSeconds != 15 || updated.AI.MaxTokens != 256 || updated.AI.TriggerScore != 55 {
		t.Fatalf("updated AI settings = %#v, want stored key flag, bounds, and trigger score", updated.AI)
	}

	auditRecords, err := daemon.repositories.Audit.List(context.Background(), store.AuditFilter{Operation: "settings.update", Limit: 10})
	if err != nil || len(auditRecords) == 0 {
		t.Fatalf("stored audit records = %#v, %v, want settings.update records", auditRecords, err)
	}
	for _, record := range auditRecords {
		if strings.Contains(record.AfterJSON, "sk-secret-value") || strings.Contains(record.BeforeJSON, "sk-secret-value") {
			t.Fatalf("settings audit leaked the API key: %q / %q", record.BeforeJSON, record.AfterJSON)
		}
	}

	// An empty key keeps the stored key; clearing removes it.
	baseUpdate.AI.APIKey = ""
	kept, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-ai-2")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings(keep key) returned an error: %v", err)
	}
	if !kept.AI.APIKeySet {
		t.Fatalf("kept AI settings = %#v, want stored key preserved", kept.AI)
	}
	baseUpdate.AI.ClearAPIKey = true
	cleared, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-ai-3")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings(clear key) returned an error: %v", err)
	}
	if cleared.AI.APIKeySet {
		t.Fatalf("cleared AI settings = %#v, want removed key", cleared.AI)
	}
}

func TestTestAIConnectionReturnsBoundedResultAndAuditsOutcome(t *testing.T) {
	t.Parallel()

	var seenAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		seenAuthorization = request.Header.Get("Authorization")
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer server.Close()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	if _, err := daemon.TestAIConnection(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-ai-4"); !errors.Is(err, ErrAIDisabled) {
		t.Fatalf("TestAIConnection(disabled) error = %v, want ErrAIDisabled", err)
	}

	update := RuntimeSettingsUpdate{
		Ingestion: IngestionSettingsView{QueueCapacity: 128, MaxRecordBytes: 65536, PollIntervalMS: 100, RecentEvents: 50},
		Sources:   []SourceSettingsView{{ID: "nginx-main", Path: "/tmp/nginx-guard/access.json", Enabled: true, Topology: "direct"}},
		AI: AISettingsUpdate{
			Enabled:        true,
			BaseURL:        server.URL + "/v1",
			Model:          "gpt-4o-mini",
			APIKey:         "sk-secret-value",
			TimeoutSeconds: 10,
			MaxTokens:      32,
		},
	}
	if _, err := daemon.UpdateRuntimeSettings(context.Background(), update, mitigation.Actor{ID: "user:admin"}, "request-ai-5"); err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	result, err := daemon.TestAIConnection(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-ai-6")
	if err != nil {
		t.Fatalf("TestAIConnection() returned an error: %v", err)
	}
	if !result.Reachable || result.Model != "gpt-4o-mini" || result.ReplyPreview != "ok" {
		t.Fatalf("TestAIConnection() result = %#v, want reachable bounded result", result)
	}
	if seenAuthorization != "Bearer sk-secret-value" {
		t.Fatalf("authorization header = %q, want bearer key", seenAuthorization)
	}

	auditRecords, err := daemon.repositories.Audit.List(context.Background(), store.AuditFilter{Operation: "ai.test", Limit: 10})
	if err != nil || len(auditRecords) != 1 {
		t.Fatalf("stored audit records = %#v, %v, want one ai.test record", auditRecords, err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(auditRecords[0].AfterJSON), &payload); err != nil {
		t.Fatalf("decode ai.test audit payload: %v", err)
	}
	if payload["outcome"] != "reachable" || payload["model"] != "gpt-4o-mini" {
		t.Fatalf("ai.test audit payload = %#v, want bounded outcome and model", payload)
	}
	if strings.Contains(auditRecords[0].AfterJSON, "sk-secret-value") {
		t.Fatalf("ai.test audit leaked the API key: %q", auditRecords[0].AfterJSON)
	}
}

func TestTestAIConnectionReportsEndpointFailureCodeAndDetail(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNotFound)
		_, _ = writer.Write([]byte(`{"error":{"message":"Invalid URL (POST /v1/v1/chat/completions)"}}`))
	}))
	defer server.Close()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	update := RuntimeSettingsUpdate{
		Ingestion: IngestionSettingsView{QueueCapacity: 128, MaxRecordBytes: 65536, PollIntervalMS: 100, RecentEvents: 50},
		Sources:   []SourceSettingsView{{ID: "nginx-main", Path: "/tmp/nginx-guard/access.json", Enabled: true, Topology: "direct"}},
		AI: AISettingsUpdate{
			Enabled:        true,
			BaseURL:        server.URL + "/v1",
			Model:          "gpt-4o-mini",
			APIKey:         "sk-secret-value",
			TimeoutSeconds: 10,
			MaxTokens:      32,
		},
	}
	if _, err := daemon.UpdateRuntimeSettings(context.Background(), update, mitigation.Actor{ID: "user:admin"}, "request-ai-7"); err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	_, err = daemon.TestAIConnection(context.Background(), mitigation.Actor{ID: "user:admin"}, "request-ai-8")
	var requestError *AIRequestError
	if !errors.As(err, &requestError) {
		t.Fatalf("TestAIConnection() error = %v, want *AIRequestError", err)
	}
	if requestError.Code != "ai_endpoint_not_found" {
		t.Fatalf("TestAIConnection() code = %q, want ai_endpoint_not_found", requestError.Code)
	}
	if !strings.Contains(requestError.Detail, "Invalid URL") {
		t.Fatalf("TestAIConnection() detail = %q, want the upstream hint", requestError.Detail)
	}
	if !errors.Is(err, ErrAIRequestFailed) {
		t.Fatalf("TestAIConnection() error = %v, want it to unwrap to ErrAIRequestFailed", err)
	}

	auditRecords, err := daemon.repositories.Audit.List(context.Background(), store.AuditFilter{Operation: "ai.test", Limit: 10})
	if err != nil || len(auditRecords) != 1 {
		t.Fatalf("stored audit records = %#v, %v, want one ai.test record", auditRecords, err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(auditRecords[0].AfterJSON), &payload); err != nil {
		t.Fatalf("decode ai.test audit payload: %v", err)
	}
	if payload["outcome"] != "failed" || payload["error_code"] != "ai_endpoint_not_found" {
		t.Fatalf("ai.test audit payload = %#v, want failed outcome and endpoint code", payload)
	}
	if strings.Contains(auditRecords[0].AfterJSON, "sk-secret-value") {
		t.Fatalf("ai.test audit leaked the API key: %q", auditRecords[0].AfterJSON)
	}
}

func TestBoundedAITextHonorsCharacterAndByteBounds(t *testing.T) {
	t.Parallel()

	if got := boundedAIText("  one \n two  ", 20); got != "one two" {
		t.Fatalf("boundedAIText(collapse) = %q, want collapsed text", got)
	}
	if got := boundedAIText("abcdef", 4); got != "abc…" || utf8.RuneCountInString(got) != 4 {
		t.Fatalf("boundedAIText(limit) = %q, want at most 4 runes with ellipsis", got)
	}
	if got := boundedAIText("text", 0); got != "" {
		t.Fatalf("boundedAIText(zero limit) = %q, want empty", got)
	}
	multibyte := strings.Repeat("界", 1000)
	bounded := boundedUTF8Bytes(multibyte, 1000)
	if len(bounded) > 1000 || !utf8.ValidString(bounded) {
		t.Fatalf("boundedUTF8Bytes() = %d bytes valid=%t, want valid text within 1000 bytes", len(bounded), utf8.ValidString(bounded))
	}
}

func TestAIAdviceEligibleUsesConfiguredTriggerScore(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })

	daemon.configuration.AI = config.AIConfig{Enabled: true, TriggerScore: 40}
	observe := policy.Decision{Action: policy.ActionObserve, Score: 39}
	if daemon.aiAdviceEligible(observe) {
		t.Fatal("aiAdviceEligible(score 39) = true, want false below trigger score 40")
	}
	observe.Score = 40
	if !daemon.aiAdviceEligible(observe) {
		t.Fatal("aiAdviceEligible(score 40) = false, want true at trigger score 40")
	}
	observe.Action = policy.ActionAllow
	if daemon.aiAdviceEligible(observe) {
		t.Fatal("aiAdviceEligible(allow) = true, want false for allow decisions")
	}
	observe.Action = policy.ActionObserve
	daemon.configuration.AI.Enabled = false
	if daemon.aiAdviceEligible(observe) {
		t.Fatal("aiAdviceEligible(disabled) = true, want false when AI is disabled")
	}
}

func TestAdviseDecisionAttachesBoundedAdviceAndSkipsCooldown(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	requests := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(request.Body)
		requests <- string(body)
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"  Check auth logs;  consider\nobservation. "}}]}`))
	}))
	defer server.Close()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	daemon.configuration.AI = config.AIConfig{
		Enabled:      true,
		BaseURL:      server.URL + "/v1",
		APIKey:       "sk-secret-value",
		Model:        "gpt-4o-mini",
		Timeout:      time.Second,
		MaxTokens:    32,
		TriggerScore: 40,
	}
	first := policy.Decision{
		ID:             "ai-advice-1",
		SourceID:       "nginx-main",
		ClientIP:       "203.0.113.9",
		PeerIP:         "198.51.100.7",
		Action:         policy.ActionObserve,
		Score:          80,
		Explanation:    "request_rate and path_diversity exceeded thresholds",
		AIAdviceStatus: AIAdviceStatusPending,
	}
	daemon.decisions.Add(first)
	daemon.adviseDecision(context.Background(), first)

	requestBody := <-requests
	for _, forbidden := range []string{"203.0.113.9", "198.51.100.7", "sk-secret-value"} {
		if strings.Contains(requestBody, forbidden) {
			t.Fatalf("AI advice prompt leaked %q: %s", forbidden, requestBody)
		}
	}
	if !strings.Contains(requestBody, `\"score\":80`) {
		t.Fatalf("AI advice prompt missing decision score: %s", requestBody)
	}
	snapshot := daemon.decisions.Snapshot(policy.Filter{Limit: 5})
	if len(snapshot) != 1 || snapshot[0].AIAdviceStatus != AIAdviceStatusReady || snapshot[0].AIAdvice != "Check auth logs; consider observation." || snapshot[0].AIAdviceErrorCode != "" {
		t.Fatalf("first advice decision = %#v, want bounded ready advice", snapshot)
	}
	if calls.Load() != 1 {
		t.Fatalf("AI advice calls = %d, want 1", calls.Load())
	}

	second := policy.Decision{
		ID:             "ai-advice-2",
		SourceID:       "nginx-main",
		ClientIP:       "203.0.113.9",
		Action:         policy.ActionObserve,
		Score:          80,
		AIAdviceStatus: AIAdviceStatusPending,
	}
	daemon.decisions.Add(second)
	daemon.adviseDecision(context.Background(), second)
	snapshot = daemon.decisions.Snapshot(policy.Filter{Limit: 5})
	foundSkipped := false
	for _, decision := range snapshot {
		if decision.ID == second.ID {
			foundSkipped = decision.AIAdviceStatus == AIAdviceStatusSkipped && decision.AIAdviceErrorCode == "ai_advice_cooldown"
		}
	}
	if !foundSkipped {
		t.Fatalf("second advice decision snapshot = %#v, want skipped cooldown", snapshot)
	}
	if calls.Load() != 1 {
		t.Fatalf("AI advice calls after cooldown = %d, want 1", calls.Load())
	}
}

func TestEnqueueAIAdviceMarksFullQueueFailed(t *testing.T) {
	t.Parallel()

	daemon, err := New(context.Background(), validSettingsTestConfiguration(t))
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	t.Cleanup(func() { _ = daemon.Close() })
	daemon.aiAdviceQueue = make(chan policy.Decision, 1)
	first := policy.Decision{ID: "ai-queue-1", AIAdviceStatus: AIAdviceStatusPending}
	second := policy.Decision{ID: "ai-queue-2", AIAdviceStatus: AIAdviceStatusPending}
	daemon.decisions.Add(first)
	daemon.decisions.Add(second)
	daemon.enqueueAIAdvice("nginx-main", first)
	daemon.enqueueAIAdvice("nginx-main", second)
	snapshot := daemon.decisions.Snapshot(policy.Filter{Limit: 5})
	foundFailed := false
	for _, decision := range snapshot {
		if decision.ID == second.ID {
			foundFailed = decision.AIAdviceStatus == AIAdviceStatusFailed && decision.AIAdviceErrorCode == "ai_advice_queue_full"
		}
	}
	if !foundFailed {
		t.Fatalf("queue-full decision snapshot = %#v, want failed ai_advice_queue_full", snapshot)
	}
}
