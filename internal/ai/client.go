// Package ai provides a bounded client for OpenAI-compatible chat completion
// endpoints. It speaks the OpenAI chat completions wire contract with the
// standard library so the daemon gains no new third-party dependency, and it
// never exposes response bodies or credentials in errors.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTimeout bounds one chat completion request.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxTokens bounds one completion response.
	DefaultMaxTokens = 512
	// maxResponseBytes bounds the accepted JSON response body.
	maxResponseBytes = 1 << 20
	// maxMessages bounds one chat request.
	maxMessages = 64
	// maxMessageCharacters bounds one chat message.
	maxMessageCharacters = 8 << 10
	// maxDetailCharacters bounds the operator-facing failure hint.
	maxDetailCharacters = 240
)

// ErrInvalidConfiguration indicates the supplied client configuration is unsafe or incomplete.
var ErrInvalidConfiguration = errors.New("ai configuration is invalid")

// ErrUnexpectedStatus indicates the upstream endpoint returned a non-success status.
var ErrUnexpectedStatus = errors.New("ai endpoint returned an unexpected status")

// Stable failure codes reported to operators. They are fixed strings so the
// WebUI and audit trail can branch on them without parsing text.
const (
	CodeEndpointUnreachable     = "ai_endpoint_unreachable"
	CodeEndpointTimeout         = "ai_endpoint_timeout"
	CodeEndpointUnauthorized    = "ai_endpoint_unauthorized"
	CodeEndpointNotFound        = "ai_endpoint_not_found"
	CodeEndpointRejected        = "ai_endpoint_rejected"
	CodeEndpointRateLimited     = "ai_endpoint_rate_limited"
	CodeEndpointError           = "ai_endpoint_error"
	CodeEndpointInvalidResponse = "ai_endpoint_invalid_response"
)

// RequestError is a failed chat completion attempt. Detail is an operator-facing
// hint with the API key redacted; Error() carries only the code and status so
// logs never repeat upstream text.
type RequestError struct {
	Code   string
	Status int
	Detail string
}

// Error reports the stable code and HTTP status without upstream text.
func (err *RequestError) Error() string {
	if err.Status != 0 {
		return fmt.Sprintf("%s: status %d", err.Code, err.Status)
	}
	return err.Code
}

// Unwrap keeps errors.Is(err, ErrUnexpectedStatus) working for HTTP failures.
func (err *RequestError) Unwrap() error {
	if err.Status != 0 {
		return ErrUnexpectedStatus
	}
	return nil
}

// Config is the validated OpenAI-compatible client configuration. BaseURL is
// the API root including the version prefix (for example
// https://api.openai.com/v1). The client appends /chat/completions, and accepts
// a BaseURL that already ends with it.
type Config struct {
	BaseURL   string
	APIKey    string
	Model     string
	Timeout   time.Duration
	MaxTokens int
}

// Message is one chat message in an OpenAI-compatible request.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Usage reports bounded token accounting returned by the endpoint.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// Result is one bounded chat completion response.
type Result struct {
	Content string
	Model   string
	Usage   Usage
}

// Client calls an OpenAI-compatible chat completions endpoint.
type Client struct {
	endpoint   string
	apiKey     string
	model      string
	maxTokens  int
	httpClient *http.Client
}

// NewClient validates the configuration and builds a bounded client.
func NewClient(configuration Config) (*Client, error) {
	endpoint, err := chatCompletionsEndpoint(configuration.BaseURL)
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(configuration.Model)
	if model == "" || len(model) > 128 || strings.ContainsAny(model, "\r\n\x00") {
		return nil, fmt.Errorf("%w: model must be a non-empty single-line value of at most 128 characters", ErrInvalidConfiguration)
	}
	if len(configuration.APIKey) > 4096 || strings.ContainsAny(configuration.APIKey, "\r\n") {
		return nil, fmt.Errorf("%w: api key must be a single-line value of at most 4096 characters", ErrInvalidConfiguration)
	}
	timeout := configuration.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > 2*time.Minute {
		return nil, fmt.Errorf("%w: timeout must be at most 2m", ErrInvalidConfiguration)
	}
	maxTokens := configuration.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	if maxTokens > 8192 {
		return nil, fmt.Errorf("%w: max_tokens must be at most 8192", ErrInvalidConfiguration)
	}
	parsedEndpoint, _ := url.Parse(endpoint)
	return &Client{
		endpoint:  endpoint,
		apiKey:    configuration.APIKey,
		model:     model,
		maxTokens: maxTokens,
		httpClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return errors.New("ai endpoint redirect limit exceeded")
				}
				if request.URL.Host != parsedEndpoint.Host {
					return errors.New("ai endpoint redirect must stay on the configured host")
				}
				return nil
			},
		},
	}, nil
}

// Chat sends one bounded chat completion request and returns the first choice.
func (client *Client) Chat(ctx context.Context, messages []Message) (Result, error) {
	if len(messages) == 0 || len(messages) > maxMessages {
		return Result{}, fmt.Errorf("%w: between 1 and %d messages are required", ErrInvalidConfiguration, maxMessages)
	}
	for _, message := range messages {
		if !validRole(message.Role) {
			return Result{}, fmt.Errorf("%w: message role is unsupported", ErrInvalidConfiguration)
		}
		if len(message.Content) > maxMessageCharacters {
			return Result{}, fmt.Errorf("%w: message content exceeds %d characters", ErrInvalidConfiguration, maxMessageCharacters)
		}
	}
	encoded, err := json.Marshal(struct {
		Model     string    `json:"model"`
		Messages  []Message `json:"messages"`
		MaxTokens int       `json:"max_tokens"`
	}{Model: client.model, Messages: messages, MaxTokens: client.maxTokens})
	if err != nil {
		return Result{}, fmt.Errorf("encode ai request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint, bytes.NewReader(encoded))
	if err != nil {
		return Result{}, fmt.Errorf("build ai request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if client.apiKey != "" {
		request.Header.Set("Authorization", "Bearer "+client.apiKey)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return Result{}, transportRequestError(err)
	}
	defer response.Body.Close()
	contents, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, &RequestError{Code: CodeEndpointUnreachable, Detail: "the endpoint response could not be read"}
	}
	if len(contents) > maxResponseBytes {
		return Result{}, &RequestError{Code: CodeEndpointInvalidResponse, Detail: "the endpoint response exceeded the size limit"}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return Result{}, statusRequestError(response.StatusCode, contents, client.apiKey)
	}
	var decoded struct {
		Model   string `json:"model"`
		Usage   Usage  `json:"usage"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(contents, &decoded); err != nil {
		return Result{}, &RequestError{Code: CodeEndpointInvalidResponse, Detail: "the endpoint did not return a chat completion payload; check the base URL path prefix"}
	}
	if len(decoded.Choices) == 0 {
		return Result{}, &RequestError{Code: CodeEndpointInvalidResponse, Detail: "the endpoint response contained no choices"}
	}
	model := decoded.Model
	if model == "" {
		model = client.model
	}
	return Result{Content: decoded.Choices[0].Message.Content, Model: model, Usage: decoded.Usage}, nil
}

func transportRequestError(err error) *RequestError {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &RequestError{Code: CodeEndpointTimeout, Detail: "the endpoint did not answer within the configured timeout"}
	}
	var urlError *url.Error
	if errors.As(err, &urlError) && urlError.Timeout() {
		return &RequestError{Code: CodeEndpointTimeout, Detail: "the endpoint did not answer within the configured timeout"}
	}
	return &RequestError{Code: CodeEndpointUnreachable, Detail: "the endpoint could not be reached; check DNS, network egress, and transport security of the base URL"}
}

func statusRequestError(status int, body []byte, apiKey string) *RequestError {
	code := CodeEndpointError
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		code = CodeEndpointUnauthorized
	case status == http.StatusNotFound:
		code = CodeEndpointNotFound
	case status == http.StatusTooManyRequests:
		code = CodeEndpointRateLimited
	case status >= 400 && status < 500:
		code = CodeEndpointRejected
	}
	detail := boundedDetail(upstreamMessage(body))
	if detail != "" && apiKey != "" {
		detail = strings.ReplaceAll(detail, apiKey, "[redacted]")
	}
	if detail == "" {
		detail = defaultFailureDetail(code)
	}
	return &RequestError{Code: code, Status: status, Detail: detail}
}

func defaultFailureDetail(code string) string {
	switch code {
	case CodeEndpointUnauthorized:
		return "the endpoint rejected the API key; check the stored key and its permissions"
	case CodeEndpointNotFound:
		return "the endpoint path or model was not found; check the base URL path prefix and the model name"
	case CodeEndpointRateLimited:
		return "the endpoint is rate limiting the request or the account has no remaining quota"
	case CodeEndpointRejected:
		return "the endpoint rejected the request; check the model name and token limit"
	default:
		return "the endpoint returned an error response"
	}
}

func upstreamMessage(body []byte) string {
	var payload struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
		Detail  string          `json:"detail"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	if len(payload.Error) > 0 {
		var object struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(payload.Error, &object); err == nil && object.Message != "" {
			return object.Message
		}
		var text string
		if err := json.Unmarshal(payload.Error, &text); err == nil && text != "" {
			return text
		}
	}
	if payload.Message != "" {
		return payload.Message
	}
	return payload.Detail
}

func boundedDetail(value string) string {
	collapsed := strings.Join(strings.Fields(value), " ")
	runes := []rune(collapsed)
	if len(runes) > maxDetailCharacters {
		return string(runes[:maxDetailCharacters]) + "…"
	}
	return collapsed
}

func validRole(role string) bool {
	switch role {
	case "system", "user", "assistant":
		return true
	default:
		return false
	}
}

func chatCompletionsEndpoint(baseURL string) (string, error) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return "", fmt.Errorf("%w: base url is required", ErrInvalidConfiguration)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: base url must be an absolute URL without credentials, query, or fragment", ErrInvalidConfiguration)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !loopbackHost(parsed.Hostname()) {
			return "", fmt.Errorf("%w: http base url is only accepted for a loopback host", ErrInvalidConfiguration)
		}
	default:
		return "", fmt.Errorf("%w: base url must use https", ErrInvalidConfiguration)
	}
	trimmedPath := strings.TrimRight(parsed.Path, "/")
	if strings.HasSuffix(trimmedPath, "/chat/completions") {
		parsed.Path = trimmedPath
	} else {
		parsed.Path = trimmedPath + "/chat/completions"
	}
	return parsed.String(), nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
