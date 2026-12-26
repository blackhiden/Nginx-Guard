package app

import (
	"context"
	"encoding/json"
	"errors"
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

// CodeAIInvalidConfiguration reports stored AI settings that fail client validation.
const CodeAIInvalidConfiguration = "ai_invalid_configuration"

// AIRequestError is a failed AI endpoint request with a stable code and a
// bounded, key-redacted detail for the operator. It unwraps to ErrAIRequestFailed.
type AIRequestError struct {
	Code   string
	Detail string
}

// Error reports the stable code and the operator-facing detail.
func (err *AIRequestError) Error() string { return err.Code + ": " + err.Detail }

// Unwrap keeps errors.Is(err, ErrAIRequestFailed) working.
func (err *AIRequestError) Unwrap() error { return ErrAIRequestFailed }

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
		return AITestResult{}, &AIRequestError{Code: CodeAIInvalidConfiguration, Detail: boundedReplyPreview(err.Error())}
	}
	started := time.Now()
	result, chatErr := client.Chat(ctx, []ai.Message{
		{Role: "system", Content: "You are the nginx-guard connectivity check. Reply very briefly."},
		{Role: "user", Content: "Reply with the single word ok."},
	})
	latency := time.Since(started).Milliseconds()
	outcome := "reachable"
	failureCode := ""
	failureDetail := ""
	if chatErr != nil {
		outcome = "failed"
		failureCode = ai.CodeEndpointError
		failureDetail = "the endpoint request failed"
		var requestError *ai.RequestError
		if errors.As(chatErr, &requestError) {
			failureCode = requestError.Code
			failureDetail = requestError.Detail
		}
	}
	afterJSON, _ := json.Marshal(struct {
		Outcome     string `json:"outcome"`
		Model       string `json:"model"`
		LatencyMS   int64  `json:"latency_ms"`
		ErrorCode   string `json:"error_code,omitempty"`
		ErrorDetail string `json:"error_detail,omitempty"`
	}{Outcome: outcome, Model: stored.AI.Model, LatencyMS: latency, ErrorCode: failureCode, ErrorDetail: failureDetail})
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
		daemon.logger.Debug("ai_connection_test_failed", "actor", actor.ID, "outcome", outcome, "error_code", failureCode)
		return AITestResult{}, &AIRequestError{Code: failureCode, Detail: failureDetail}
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
