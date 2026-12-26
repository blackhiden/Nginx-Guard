package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewClientRejectsUnsafeConfiguration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		configuration Config
	}{
		{name: "empty base url", configuration: Config{Model: "gpt-4o-mini"}},
		{name: "remote plaintext http", configuration: Config{BaseURL: "http://api.example.test/v1", Model: "gpt-4o-mini"}},
		{name: "embedded credentials", configuration: Config{BaseURL: "https://user:pass@api.example.test/v1", Model: "gpt-4o-mini"}},
		{name: "query string", configuration: Config{BaseURL: "https://api.example.test/v1?key=1", Model: "gpt-4o-mini"}},
		{name: "unsupported scheme", configuration: Config{BaseURL: "file:///tmp/v1", Model: "gpt-4o-mini"}},
		{name: "missing model", configuration: Config{BaseURL: "https://api.example.test/v1"}},
		{name: "multiline model", configuration: Config{BaseURL: "https://api.example.test/v1", Model: "gpt\n4o"}},
		{name: "multiline api key", configuration: Config{BaseURL: "https://api.example.test/v1", Model: "gpt-4o-mini", APIKey: "sk-bad\nheader"}},
		{name: "timeout beyond bound", configuration: Config{BaseURL: "https://api.example.test/v1", Model: "gpt-4o-mini", Timeout: 3 * time.Minute}},
		{name: "max tokens beyond bound", configuration: Config{BaseURL: "https://api.example.test/v1", Model: "gpt-4o-mini", MaxTokens: 9000}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewClient(testCase.configuration); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewClient() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestChatCallsOpenAICompatibleEndpoint(t *testing.T) {
	t.Parallel()

	var (
		requestPath   string
		authorization string
		model         string
		maxTokens     int
	)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestPath = request.URL.Path
		authorization = request.Header.Get("Authorization")
		var body struct {
			Model     string `json:"model"`
			MaxTokens int    `json:"max_tokens"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		model = body.Model
		maxTokens = body.MaxTokens
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"model":"gpt-4o-mini-2024-07-18","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":6}}`))
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL + "/v1", APIKey: "sk-test", Model: "gpt-4o-mini", MaxTokens: 32})
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	result, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}})
	if err != nil {
		t.Fatalf("Chat() returned an error: %v", err)
	}
	if requestPath != "/v1/chat/completions" {
		t.Fatalf("request path = %q, want /v1/chat/completions", requestPath)
	}
	if authorization != "Bearer sk-test" {
		t.Fatalf("authorization header = %q, want bearer key", authorization)
	}
	if model != "gpt-4o-mini" || maxTokens != 32 {
		t.Fatalf("request model/max_tokens = %q/%d, want gpt-4o-mini/32", model, maxTokens)
	}
	if result.Content != "ok" || result.Model != "gpt-4o-mini-2024-07-18" || result.Usage.TotalTokens != 6 {
		t.Fatalf("Chat() result = %#v, want decoded content, model, and usage", result)
	}
}

func TestChatReportsUnexpectedStatusWithoutLeakingBody(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(`{"error":{"message":"invalid key secret-token-value"}}`))
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL + "/v1", APIKey: "sk-test", Model: "gpt-4o-mini"})
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	_, err = client.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}})
	if !errors.Is(err, ErrUnexpectedStatus) {
		t.Fatalf("Chat() error = %v, want ErrUnexpectedStatus", err)
	}
	if !strings.Contains(err.Error(), "status 401") {
		t.Fatalf("Chat() error = %v, want status 401", err)
	}
	if strings.Contains(err.Error(), "secret-token-value") {
		t.Fatalf("Chat() error leaked the upstream response body: %v", err)
	}
}

func TestNewClientAcceptsAPIrootAndFullEndpoint(t *testing.T) {
	t.Parallel()

	cases := []string{
		"https://api.openai.com/v1",
		"https://api.openai.com/v1/",
		"https://api.openai.com/v1/chat/completions",
		"https://api.openai.com/v1/chat/completions/",
	}
	for _, baseURL := range cases {
		client, err := NewClient(Config{BaseURL: baseURL, Model: "gpt-4o-mini"})
		if err != nil {
			t.Fatalf("NewClient(%q) returned an error: %v", baseURL, err)
		}
		if client.endpoint != "https://api.openai.com/v1/chat/completions" {
			t.Fatalf("NewClient(%q) endpoint = %q, want the chat completions URL", baseURL, client.endpoint)
		}
	}
}

func TestChatClassifiesEndpointFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		status       int
		body         string
		wantCode     string
		wantDetail   string
	}{
		{
			name:       "unauthorized",
			status:     http.StatusUnauthorized,
			body:       `{"error":{"message":"Incorrect API key provided"}}`,
			wantCode:   CodeEndpointUnauthorized,
			wantDetail: "Incorrect API key provided",
		},
		{
			name:       "wrong path",
			status:     http.StatusNotFound,
			body:       `{"error":{"message":"Invalid URL (POST /v1/chat/completions)"}}`,
			wantCode:   CodeEndpointNotFound,
			wantDetail: "Invalid URL",
		},
		{
			name:       "rejected model",
			status:     http.StatusBadRequest,
			body:       `{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model."}}`,
			wantCode:   CodeEndpointRejected,
			wantDetail: "Unsupported parameter",
		},
		{
			name:       "quota",
			status:     http.StatusTooManyRequests,
			body:       `{"error":{"message":"Rate limit reached"}}`,
			wantCode:   CodeEndpointRateLimited,
			wantDetail: "Rate limit reached",
		},
		{
			name:       "server error without body",
			status:     http.StatusInternalServerError,
			body:       `upstream unavailable`,
			wantCode:   CodeEndpointError,
			wantDetail: "the endpoint returned an error response",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(testCase.status)
				_, _ = writer.Write([]byte(testCase.body))
			}))
			defer server.Close()

			client, err := NewClient(Config{BaseURL: server.URL + "/v1", APIKey: "sk-test", Model: "gpt-4o-mini"})
			if err != nil {
				t.Fatalf("NewClient() returned an error: %v", err)
			}
			_, err = client.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}})
			var requestError *RequestError
			if !errors.As(err, &requestError) {
				t.Fatalf("Chat() error = %v, want *RequestError", err)
			}
			if requestError.Code != testCase.wantCode {
				t.Fatalf("Chat() code = %q, want %q", requestError.Code, testCase.wantCode)
			}
			if requestError.Status != testCase.status {
				t.Fatalf("Chat() status = %d, want %d", requestError.Status, testCase.status)
			}
			if !strings.Contains(requestError.Detail, testCase.wantDetail) {
				t.Fatalf("Chat() detail = %q, want %q", requestError.Detail, testCase.wantDetail)
			}
		})
	}
}

func TestChatRedactsAPIKeyFromFailureDetail(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte(`{"error":{"message":"key sk-secret-value is not valid"}}`))
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL + "/v1", APIKey: "sk-secret-value", Model: "gpt-4o-mini"})
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	_, err = client.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}})
	var requestError *RequestError
	if !errors.As(err, &requestError) {
		t.Fatalf("Chat() error = %v, want *RequestError", err)
	}
	if strings.Contains(requestError.Detail, "sk-secret-value") {
		t.Fatalf("Chat() detail leaked the API key: %q", requestError.Detail)
	}
	if !strings.Contains(requestError.Detail, "[redacted]") {
		t.Fatalf("Chat() detail = %q, want redacted key", requestError.Detail)
	}
}

func TestChatReportsTimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		server.Close()
	}()

	client, err := NewClient(Config{BaseURL: server.URL + "/v1", Model: "gpt-4o-mini", Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	_, err = client.Chat(context.Background(), []Message{{Role: "user", Content: "ping"}})
	var requestError *RequestError
	if !errors.As(err, &requestError) {
		t.Fatalf("Chat() error = %v, want *RequestError", err)
	}
	if requestError.Code != CodeEndpointTimeout {
		t.Fatalf("Chat() code = %q, want %q", requestError.Code, CodeEndpointTimeout)
	}
}

func TestChatRejectsInvalidMessages(t *testing.T) {
	t.Parallel()

	client, err := NewClient(Config{BaseURL: "http://127.0.0.1:11434/v1", Model: "llama3.1"})
	if err != nil {
		t.Fatalf("NewClient() returned an error: %v", err)
	}
	if _, err := client.Chat(context.Background(), nil); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Chat(nil) error = %v, want ErrInvalidConfiguration", err)
	}
	if _, err := client.Chat(context.Background(), []Message{{Role: "tool", Content: "x"}}); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("Chat(unsupported role) error = %v, want ErrInvalidConfiguration", err)
	}
}
