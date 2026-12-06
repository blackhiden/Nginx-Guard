package policy

import "testing"

func FuzzParseDoesNotPanicOnUntrustedPolicyYAML(f *testing.F) {
	f.Add([]byte(`id: fuzz
version: 1
limits: {max_tracked_keys: 10, max_events_per_key: 10, max_paths: 10}
rules:
  scope: host
  window: 1m
  signals: {request_rate: {threshold: 2, weight: 20}}
  decision: {observe_score: 20, recommendation_score: 40}
`))
	f.Add([]byte("not: [valid"))
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = Parse(input)
	})
}
