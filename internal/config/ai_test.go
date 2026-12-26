package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseAIAppliesDefaultsWhenUnset(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.AI.Enabled {
		t.Fatalf("AI.Enabled = true, want disabled by default")
	}
	if configuration.AI.Timeout != DefaultAITimeout || configuration.AI.MaxTokens != DefaultAIMaxTokens || configuration.AI.TriggerScore != DefaultAITriggerScore {
		t.Fatalf("AI defaults = %#v, want %s, %d tokens, and trigger score %d", configuration.AI, DefaultAITimeout, DefaultAIMaxTokens, DefaultAITriggerScore)
	}
}

func TestParseAIEnabledConfiguration(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration + `
ai:
  enabled: true
  base_url: https://api.openai.com/v1
  api_key: sk-test-key
  model: gpt-4o-mini
  timeout: 10s
  max_tokens: 256
  trigger_score: 55
`))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if !configuration.AI.Enabled || configuration.AI.BaseURL != "https://api.openai.com/v1" || configuration.AI.Model != "gpt-4o-mini" {
		t.Fatalf("AI configuration = %#v, want enabled OpenAI-compatible endpoint", configuration.AI)
	}
	if configuration.AI.Timeout != 10*time.Second || configuration.AI.MaxTokens != 256 || configuration.AI.TriggerScore != 55 {
		t.Fatalf("AI bounds = %#v, want 10s, 256 tokens, and trigger score 55", configuration.AI)
	}
	if configuration.AI.APIKey != "sk-test-key" {
		t.Fatalf("AI.APIKey was not decoded from YAML")
	}
}

func TestParseAIRejectsUnsafeConfiguration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		ai      string
		wantErr string
	}{
		{
			name:    "missing base url",
			ai:      "  enabled: true\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n",
			wantErr: "ai.base_url is required",
		},
		{
			name:    "missing model",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  timeout: 10s\n  max_tokens: 256\n",
			wantErr: "ai.model is required",
		},
		{
			name:    "plaintext remote endpoint",
			ai:      "  enabled: true\n  base_url: http://api.example.test/v1\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n",
			wantErr: "ai.base_url must be an https URL",
		},
		{
			name:    "embedded credentials",
			ai:      "  enabled: true\n  base_url: https://user:secret@api.example.test/v1\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n",
			wantErr: "ai.base_url must be an https URL",
		},
		{
			name:    "multiline api key",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  api_key: \"sk-bad\\nheader\"\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n",
			wantErr: "ai.api_key must be a single-line value",
		},
		{
			name:    "timeout below minimum",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  model: gpt-4o-mini\n  timeout: 500ms\n  max_tokens: 256\n",
			wantErr: "ai.timeout must be between 1s and 2m",
		},
		{
			name:    "token bound exceeded",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 9000\n",
			wantErr: "ai.max_tokens must be between 1 and 8192",
		},
		{
			name:    "trigger score bound exceeded",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n  trigger_score: 1001\n",
			wantErr: "ai.trigger_score must be between 1 and 1000",
		},
		{
			name:    "negative trigger score",
			ai:      "  enabled: true\n  base_url: https://api.openai.com/v1\n  model: gpt-4o-mini\n  timeout: 10s\n  max_tokens: 256\n  trigger_score: -1\n",
			wantErr: "ai.trigger_score must be between 1 and 1000",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			_, err := Parse([]byte(validConfiguration + "ai:\n" + testCase.ai))
			if err == nil || !strings.Contains(err.Error(), testCase.wantErr) {
				t.Fatalf("Parse() error = %v, want %q", err, testCase.wantErr)
			}
		})
	}
}

func TestParseAIAllowsLoopbackHTTPEndpoint(t *testing.T) {
	t.Parallel()

	configuration, err := Parse([]byte(validConfiguration + `
ai:
  enabled: true
  base_url: http://127.0.0.1:11434/v1
  model: llama3.1
  timeout: 30s
  max_tokens: 128
`))
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if configuration.AI.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("AI.BaseURL = %q, want loopback endpoint", configuration.AI.BaseURL)
	}
}
