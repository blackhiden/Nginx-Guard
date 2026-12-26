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
)

// ErrInvalidConfiguration indicates the supplied client configuration is unsafe or incomplete.
var ErrInvalidConfiguration = errors.New("ai configuration is invalid")

// ErrUnexpectedStatus indicates the upstream endpoint returned a non-success status.
var ErrUnexpectedStatus = errors.New("ai endpoint returned an unexpected status")

// Config is the validated OpenAI-compatible client configuration. BaseURL is
// the API root including the version prefix (for example
// https://api.openai.com/v1); the client appends /chat/completions.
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
		return Result{}, fmt.Errorf("call ai endpoint: %w", err)
	}
	defer response.Body.Close()
	contents, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("read ai response: %w", err)
	}
	if len(contents) > maxResponseBytes {
		return Result{}, errors.New("ai response exceeds the configured limit")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return Result{}, fmt.Errorf("%w: status %d", ErrUnexpectedStatus, response.StatusCode)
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
		return Result{}, fmt.Errorf("decode ai response: %w", err)
	}
	if len(decoded.Choices) == 0 {
		return Result{}, errors.New("ai response contained no choices")
	}
	model := decoded.Model
	if model == "" {
		model = client.model
	}
	return Result{Content: decoded.Choices[0].Message.Content, Model: model, Usage: decoded.Usage}, nil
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
	return strings.TrimRight(parsed.String(), "/") + "/chat/completions", nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}
