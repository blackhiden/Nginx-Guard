package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/source"
)

func TestParserParsesAndNormalizesDocumentedFields(t *testing.T) {
	t.Parallel()

	contents, err := os.ReadFile(filepath.Join("testdata", "valid.jsonl"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	firstLine := strings.SplitN(string(contents), "\n", 2)[0]
	parser, err := NewParser("nginx-main", "fallback.example.invalid")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	receivedAt := time.Date(2026, 12, 6, 6, 0, 2, 0, time.UTC)

	parsed, err := parser.Parse(source.Record{Line: []byte(firstLine), ReceivedAt: receivedAt})
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if parsed.SourceID != "nginx-main" || parsed.ClientIP.String() != "203.0.113.10" || parsed.PeerIP.String() != "203.0.113.10" {
		t.Fatalf("unexpected normalized addresses/source: %#v", parsed)
	}
	if parsed.URIPath != "/admin/login" || parsed.VHost != "www.example.invalid" || parsed.Status != 404 || parsed.Method != "GET" {
		t.Fatalf("unexpected canonical event: %#v", parsed)
	}
	if parsed.IngestionLag != 1877*time.Millisecond {
		t.Fatalf("IngestionLag = %s, want 1.877s", parsed.IngestionLag)
	}
}

func TestParserRejectsMalformedRequiredFieldsWithStableCodes(t *testing.T) {
	t.Parallel()

	parser, err := NewParser("nginx-main", "")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	base := `{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.10","peer_ip":"203.0.113.10","server_name":"www.example.invalid","method":"GET","uri":"/ok","status":200}`
	tests := []struct {
		name string
		line string
		code string
	}{
		{name: "json", line: "not-json", code: ErrorInvalidJSON},
		{name: "timestamp", line: strings.Replace(base, "2026-12-06T06:00:00Z", "nope", 1), code: ErrorInvalidTimestamp},
		{name: "client", line: strings.Replace(base, "203.0.113.10", "not-an-ip", 1), code: ErrorInvalidClientIP},
		{name: "peer", line: strings.Replace(base, "\"peer_ip\":\"203.0.113.10\"", "\"peer_ip\":\"not-a-peer\"", 1), code: ErrorInvalidPeerIP},
		{name: "status", line: strings.Replace(base, "\"status\":200", "\"status\":99", 1), code: ErrorInvalidStatus},
		{name: "method", line: strings.Replace(base, "\"method\":\"GET\"", "\"method\":\"\"", 1), code: ErrorInvalidMethod},
		{name: "path", line: strings.Replace(base, "\"uri\":\"/ok\"", "\"uri\":\"relative\"", 1), code: ErrorInvalidPath},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := parser.Parse(source.Record{Line: []byte(test.line), ReceivedAt: time.Now().UTC()})
			if err == nil || ErrorCode(err) != test.code {
				t.Fatalf("Parse() error = %v, code = %q, want %q", err, ErrorCode(err), test.code)
			}
		})
	}
}

func TestParserUsesHostAndConfiguredFallbackForVHost(t *testing.T) {
	t.Parallel()

	parser, err := NewParser("nginx-main", "fallback.example.invalid")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	base := `{"time":"2026-12-06T06:00:00Z","client_ip":"2001:db8::1","peer_ip":"-","server_name":"-","host":"api.example.invalid","method":"GET","uri":"/ok","status":200}`
	parsed, err := parser.Parse(source.Record{Line: []byte(base), ReceivedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if parsed.PeerIP.IsValid() || parsed.VHost != "api.example.invalid" {
		t.Fatalf("event = %#v, want absent peer and host vhost", parsed)
	}
}

func TestParserBoundsOptionalVHostAndClampsFutureLag(t *testing.T) {
	t.Parallel()

	parser, err := NewParser("nginx-main", "fallback.example.invalid")
	if err != nil {
		t.Fatalf("NewParser() returned an error: %v", err)
	}
	line := `{"time":"2026-12-06T06:00:01Z","client_ip":"203.0.113.10","peer_ip":"-","server_name":"` + strings.Repeat("a", 254) + `","host":"-","method":"GET","uri":"/ok","status":200}`
	parsed, err := parser.Parse(source.Record{Line: []byte(line), ReceivedAt: time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("Parse() returned an error: %v", err)
	}
	if parsed.VHost != "fallback.example.invalid" || parsed.IngestionLag != 0 {
		t.Fatalf("event = %#v, want bounded fallback vhost and zero lag", parsed)
	}
}

func TestParserRetainsOnlyValidConnectionRequestCounts(t *testing.T) {
	t.Parallel()

	parser, err := NewParser("nginx-main", "")
	if err != nil {
		t.Fatal(err)
	}
	base := `{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.10","peer_ip":"-","method":"GET","uri":"/ok","status":200,"connection":"91","connection_requests":"7"}`
	parsed, err := parser.Parse(source.Record{Line: []byte(base), ReceivedAt: time.Now().UTC()})
	if err != nil || parsed.ConnectionRequests != 7 {
		t.Fatalf("Parse() = %#v, %v; want connection request count 7", parsed, err)
	}
	invalid := strings.Replace(base, `"connection_requests":"7"`, `"connection_requests":"invalid"`, 1)
	parsed, err = parser.Parse(source.Record{Line: []byte(invalid), ReceivedAt: time.Now().UTC()})
	if err != nil || parsed.ConnectionRequests != 0 {
		t.Fatalf("Parse() = %#v, %v; want ignored optional count", parsed, err)
	}
}

func FuzzParserDoesNotPanicOnUntrustedInput(f *testing.F) {
	f.Add([]byte(`{"time":"2026-12-06T06:00:00Z","client_ip":"203.0.113.10","peer_ip":"-","method":"GET","uri":"/","status":200}`))
	f.Add([]byte("not-json"))
	f.Add([]byte(`{"time":null}`))

	parser, err := NewParser("fuzz", "")
	if err != nil {
		f.Fatalf("NewParser() returned an error: %v", err)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = parser.Parse(source.Record{Line: input, ReceivedAt: time.Now().UTC()})
	})
}
