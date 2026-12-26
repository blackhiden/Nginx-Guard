package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/ai"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

// maxReplyPreviewCharacters bounds the reply excerpt returned to an operator.
const maxReplyPreviewCharacters = 200

// ErrAIDisabled indicates the AI integration is disabled in the stored configuration.
var ErrAIDisabled = errors.New("ai integration is disabled")

// ErrAIRequestFailed indicates the configured AI endpoint did not complete a bounded request.
var ErrAIRequestFailed = errors.New("ai request failed")

// AITestResult is the bounded, non-sensitive result of an operator-requested
// AI connectivity check. It never contains the API key or a raw upstream body.
type AITestResult struct {
	Reachable    bool   `json:"reachable"`
	Model        string `json:"model"`
	LatencyMS    int64  `json:"latency_ms"`
	ReplyPreview string `json:"reply_preview"`
}

// TestAIConnection sends one bounded chat completion request using the stored
// SQLite AI configuration. It never mutates firewall state, policy, or the
// stored configuration, and it records an audited outcome without the API key.
func (daemon *Daemon) TestAIConnection(ctx context.Context, actor mitigation.Actor, requestID string) (AITestResult, error) {
	if strings.TrimSpace(actor.ID) == "" || len(actor.ID) > 256 {
		return AITestResult{}, errors.New("authenticated actor is invalid")
	}
	_, stored, err := daemon.storedConfiguration(ctx)
	if err != nil {
		return AITestResult{}, err
	}
	if !stored.AI.Enabled {
		return AITestResult{}, ErrAIDisabled
	}
	client, err := ai.NewClient(ai.Config{
		BaseURL:   stored.AI.BaseURL,
		APIKey:    stored.AI.APIKey,
		Model:     stored.AI.Model,
		Timeout:   stored.AI.Timeout,
		MaxTokens: stored.AI.MaxTokens,
	})
	if err != nil {
		return AITestResult{}, fmt.Errorf("%w: %v", ErrInvalidSettings, err)
	}
	started := time.Now()
	result, chatErr := client.Chat(ctx, []ai.Message{
		{Role: "system", Content: "You are the nginx-guard connectivity check. Reply very briefly."},
		{Role: "user", Content: "Reply with the single word ok."},
	})
	latency := time.Since(started).Milliseconds()
	outcome := "reachable"
	if chatErr != nil {
		outcome = "failed"
	}
	afterJSON, _ := json.Marshal(struct {
		Outcome   string `json:"outcome"`
		Model     string `json:"model"`
		LatencyMS int64  `json:"latency_ms"`
	}{Outcome: outcome, Model: stored.AI.Model, LatencyMS: latency})
	audit := store.AuditRecord{
		ID:          uuid.NewString(),
		OccurredAt:  time.Now().UTC(),
		Actor:       actor.ID,
		ActorUID:    actor.UID,
		ActorUserID: actor.UserID,
		Operation:   "ai.test",
		TargetType:  "ai_integration",
		TargetID:    stored.AI.Model,
		Reason:      "operator tested the configured AI endpoint",
		AfterJSON:   string(afterJSON),
		RequestID:   requestID,
	}
	if auditErr := daemon.repositories.Audit.Record(ctx, audit); auditErr != nil {
		return AITestResult{}, auditErr
	}
	if chatErr != nil {
		daemon.logger.Debug("ai_connection_test_failed", "actor", actor.ID, "outcome", outcome)
		return AITestResult{}, fmt.Errorf("%w: %v", ErrAIRequestFailed, chatErr)
	}
	daemon.logger.Debug("ai_connection_test_succeeded",
		"actor", actor.ID,
		"model", stored.AI.Model,
		"latency_ms", latency,
	)
	return AITestResult{
		Reachable:    true,
		Model:        result.Model,
		LatencyMS:    latency,
		ReplyPreview: boundedReplyPreview(result.Content),
	}, nil
}

func boundedReplyPreview(content string) string {
	collapsed := strings.Join(strings.Fields(content), " ")
	runes := []rune(collapsed)
	if len(runes) > maxReplyPreviewCharacters {
		return string(runes[:maxReplyPreviewCharacters]) + "…"
	}
	return collapsed
}
