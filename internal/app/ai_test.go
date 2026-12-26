package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/mitigation"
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
	}
	updated, err := daemon.UpdateRuntimeSettings(context.Background(), baseUpdate, mitigation.Actor{ID: "user:admin"}, "request-ai-1")
	if err != nil {
		t.Fatalf("UpdateRuntimeSettings() returned an error: %v", err)
	}
	if !updated.AI.Enabled || updated.AI.BaseURL != "https://api.openai.com/v1" || updated.AI.Model != "gpt-4o-mini" {
		t.Fatalf("updated AI settings = %#v, want enabled OpenAI-compatible endpoint", updated.AI)
	}
	if !updated.AI.APIKeySet || updated.AI.TimeoutSeconds != 15 || updated.AI.MaxTokens != 256 {
		t.Fatalf("updated AI settings = %#v, want stored key flag and bounds", updated.AI)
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
