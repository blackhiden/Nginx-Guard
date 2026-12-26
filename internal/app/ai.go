package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nginx-guard/nginx-guard/internal/ai"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/mitigation"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	"github.com/nginx-guard/nginx-guard/internal/store"
)

// maxReplyPreviewCharacters bounds the reply excerpt returned to an operator.
const maxReplyPreviewCharacters = 200

const (
	// AIAdviceStatusPending marks a decision whose advisory request is queued.
	AIAdviceStatusPending = "pending"
	// AIAdviceStatusReady marks a decision with bounded advisory guidance.
	AIAdviceStatusReady = "ready"
	// AIAdviceStatusFailed marks a decision whose advisory request failed.
	AIAdviceStatusFailed = "failed"
	// AIAdviceStatusSkipped marks a decision whose advisory request was skipped.
	AIAdviceStatusSkipped = "skipped"

	aiAdviceQueueCapacity   = 64
	maxTrackedAdviceSources = 4096
	maxAIAdviceCharacters    = 600
	maxAIAdvicePromptChars   = 7000
	maxAIAdvicePromptBytes   = 8 << 10
)

const aiAdviceSystemPrompt = "You are an advisory assistant inside nginx-guard, a Linux Nginx traffic observation and nftables mitigation daemon. You receive one sanitized, privacy-preserving policy decision summary. Give concise, defensive operational advice for a human operator: what the signal pattern may indicate, what to verify in Nginx or application logs, and proportionate next steps such as continued observation, tuning policy thresholds, or considering a temporary manual block through nginx-guard. You have no access to the firewall, stored configuration, or credentials. Never claim actions were taken, never propose raw shell commands, and never instruct automatic policy or firewall changes; your reply is advisory only."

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
	return boundedAIText(content, maxReplyPreviewCharacters)
}

func (daemon *Daemon) processAIAdvice(runContext context.Context) {
	defer daemon.workers.Done()
	for {
		select {
		case <-runContext.Done():
			return
		case decision := <-daemon.aiAdviceQueue:
			daemon.adviseDecision(runContext, decision)
		}
	}
}

func (daemon *Daemon) adviseDecision(runContext context.Context, decision policy.Decision) {
	if runContext.Err() != nil {
		return
	}
	cooldown := daemon.configuration.Policy.Cooldown
	if cooldown <= 0 {
		cooldown = 5 * time.Minute
	}
	now := time.Now().UTC()
	if len(daemon.aiAdviceLast) >= maxTrackedAdviceSources {
		for key, last := range daemon.aiAdviceLast {
			if now.Sub(last) >= cooldown {
				delete(daemon.aiAdviceLast, key)
			}
		}
	}
	if len(daemon.aiAdviceLast) >= maxTrackedAdviceSources {
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusSkipped, "", "ai_advice_capacity")
		daemon.logger.Debug("ai_advice_skipped",
			slog.String("decision_id", decision.ID),
			slog.String("reason", "capacity"),
		)
		return
	}
	if last, exists := daemon.aiAdviceLast[decision.ClientIP]; exists && now.Sub(last) < cooldown {
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusSkipped, "", "ai_advice_cooldown")
		daemon.logger.Debug("ai_advice_skipped",
			slog.String("decision_id", decision.ID),
			slog.String("reason", "cooldown"),
		)
		return
	}
	daemon.aiAdviceLast[decision.ClientIP] = now
	configuration := daemon.configuration.AI
	client, err := ai.NewClient(ai.Config{
		BaseURL:   configuration.BaseURL,
		APIKey:    configuration.APIKey,
		Model:     configuration.Model,
		Timeout:   configuration.Timeout,
		MaxTokens: configuration.MaxTokens,
	})
	if err != nil {
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusFailed, "", CodeAIInvalidConfiguration)
		daemon.logger.Debug("ai_advice_failed",
			slog.String("decision_id", decision.ID),
			slog.String("error_code", CodeAIInvalidConfiguration),
		)
		return
	}
	result, chatErr := client.Chat(runContext, aiAdviceMessages(decision))
	if runContext.Err() != nil {
		return
	}
	if chatErr != nil {
		code := ai.CodeEndpointError
		var requestError *ai.RequestError
		if errors.As(chatErr, &requestError) {
			code = requestError.Code
		}
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusFailed, "", code)
		daemon.logger.Debug("ai_advice_failed",
			slog.String("decision_id", decision.ID),
			slog.String("error_code", code),
		)
		return
	}
	advice := boundedAIText(result.Content, maxAIAdviceCharacters)
	if advice == "" {
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusFailed, "", ai.CodeEndpointInvalidResponse)
		return
	}
	daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusReady, advice, "")
	daemon.logger.Debug("ai_advice_ready",
		slog.String("decision_id", decision.ID),
		slog.String("source_id", decision.SourceID),
		slog.Int("score", decision.Score),
	)
}

func boundedAIText(content string, limit int) string {
	if limit <= 0 {
		return ""
	}
	collapsed := strings.Join(strings.Fields(content), " ")
	runes := []rune(collapsed)
	if len(runes) > limit {
		return string(runes[:limit-1]) + "…"
	}
	return collapsed
}

func boundedUTF8Bytes(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	if limit <= 0 {
		return ""
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// aiAdviceMessages builds a bounded prompt from sanitized decision fields. It
// never includes client or peer addresses, raw log lines, query strings,
// headers, cookies, credentials, or the API key.
func aiAdviceMessages(decision policy.Decision) []ai.Message {
	type adviceSignal struct {
		Code        string  `json:"code"`
		Description string  `json:"description"`
		Observed    float64 `json:"observed"`
		Threshold   float64 `json:"threshold"`
		WindowMS    int64   `json:"window_ms"`
		Weight      int     `json:"weight"`
	}
	signals := make([]adviceSignal, 0, len(decision.Signals))
	for _, signal := range decision.Signals {
		signals = append(signals, adviceSignal{
			Code:        signal.Code,
			Description: signal.Description,
			Observed:    signal.Observed,
			Threshold:   signal.Threshold,
			WindowMS:    signal.WindowMS,
			Weight:      signal.Weight,
		})
	}
	encoded, _ := json.Marshal(struct {
		PolicyID      string         `json:"policy_id"`
		PolicyVersion int            `json:"policy_version"`
		SourceID      string         `json:"source_id"`
		VHost         string         `json:"vhost,omitempty"`
		Scope         string         `json:"scope"`
		Action        string         `json:"action"`
		Score         int            `json:"score"`
		ReasonCode    string         `json:"reason_code"`
		Explanation   string         `json:"explanation"`
		Signals       []adviceSignal `json:"signals"`
	}{
		PolicyID:      decision.PolicyID,
		PolicyVersion: decision.PolicyVersion,
		SourceID:      decision.SourceID,
		VHost:         decision.VHost,
		Scope:         decision.Scope,
		Action:        decision.Action,
		Score:         decision.Score,
		ReasonCode:    decision.ReasonCode,
		Explanation:   decision.Explanation,
		Signals:       signals,
	})
	return []ai.Message{
		{Role: "system", Content: aiAdviceSystemPrompt},
		{Role: "user", Content: boundedUTF8Bytes(boundedAIText("Decision summary: "+string(encoded), maxAIAdvicePromptChars), maxAIAdvicePromptBytes)},
	}
}

// aiAdviceEligible reports whether a decision reaches the configured AI advice
// trigger score. The AI never changes the decision action; it only annotates
// a decision the policy evaluator already produced.
func (daemon *Daemon) aiAdviceEligible(decision policy.Decision) bool {
	configuration := daemon.configuration.AI
	if !configuration.Enabled || decision.Action == policy.ActionAllow {
		return false
	}
	triggerScore := configuration.TriggerScore
	if triggerScore <= 0 {
		triggerScore = config.DefaultAITriggerScore
	}
	return decision.Score >= triggerScore
}

// enqueueAIAdvice submits one decision for bounded asynchronous advisory
// generation. A full queue marks the advice failed without blocking ingestion.
func (daemon *Daemon) enqueueAIAdvice(sourceID string, decision policy.Decision) {
	if decision.AIAdviceStatus != AIAdviceStatusPending || daemon.aiAdviceQueue == nil {
		return
	}
	select {
	case daemon.aiAdviceQueue <- decision:
	default:
		daemon.decisions.UpdateAIAdvice(decision.ID, AIAdviceStatusFailed, "", "ai_advice_queue_full")
		daemon.logger.Debug("ai_advice_queue_full",
			slog.String("source_id", sourceID),
			slog.String("decision_id", decision.ID),
		)
	}
}
