// Package nginx parses structured Nginx access-log records and tails file sources.
package nginx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/nginx-guard/nginx-guard/internal/event"
	"github.com/nginx-guard/nginx-guard/internal/source"
)

const (
	maxVHostLength = 253

	// ErrorInvalidJSON identifies malformed JSON or a record with trailing data.
	ErrorInvalidJSON = "invalid_json"
	// ErrorInvalidTimestamp identifies a missing or unsupported Nginx timestamp.
	ErrorInvalidTimestamp = "invalid_timestamp"
	// ErrorInvalidClientIP identifies a missing or malformed client address.
	ErrorInvalidClientIP = "invalid_client_ip"
	// ErrorInvalidPeerIP identifies a non-placeholder malformed peer address.
	ErrorInvalidPeerIP = "invalid_peer_ip"
	// ErrorInvalidStatus identifies a missing, non-integer, or invalid HTTP status.
	ErrorInvalidStatus = "invalid_status"
	// ErrorInvalidMethod identifies a missing or invalid HTTP method token.
	ErrorInvalidMethod = "invalid_method"
	// ErrorInvalidPath identifies a missing, malformed, or unsafe URI path.
	ErrorInvalidPath = "invalid_path"
)

// ParseError reports a stable record rejection code without including raw input.
type ParseError struct {
	Code string
	Err  error
}

func (errorValue *ParseError) Error() string {
	return errorValue.Code
}

func (errorValue *ParseError) Unwrap() error {
	return errorValue.Err
}

// ErrorCode returns the stable parser error code, or an empty string for other errors.
func ErrorCode(err error) string {
	var parseError *ParseError
	if errors.As(err, &parseError) {
		return parseError.Code
	}
	return ""
}

// Parser converts one configured source's JSON records to canonical events.
type Parser struct {
	sourceID     string
	defaultVHost string
}

// NewParser creates a parser bound to a configured source ID.
func NewParser(sourceID, defaultVHost string) (*Parser, error) {
	if strings.TrimSpace(sourceID) == "" {
		return nil, errors.New("source ID is required")
	}
	return &Parser{sourceID: sourceID, defaultVHost: strings.TrimSpace(defaultVHost)}, nil
}

type inputRecord struct {
	Time               string          `json:"time"`
	ClientIP           string          `json:"client_ip"`
	PeerIP             string          `json:"peer_ip"`
	ServerName         string          `json:"server_name"`
	Host               string          `json:"host"`
	Method             string          `json:"method"`
	URI                string          `json:"uri"`
	Status             json.Number     `json:"status"`
	RequestLength      json.RawMessage `json:"request_length"`
	BytesSent          json.RawMessage `json:"bytes_sent"`
	RequestTime        json.RawMessage `json:"request_time"`
	UpstreamStatus     json.RawMessage `json:"upstream_status"`
	Connection         json.RawMessage `json:"connection"`
	ConnectionRequests json.RawMessage `json:"connection_requests"`
}

// Parse converts an ephemeral raw source record into a canonical event.
func (parser *Parser) Parse(record source.Record) (event.Event, error) {
	decoder := json.NewDecoder(bytes.NewReader(record.Line))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()

	var input inputRecord
	if err := decoder.Decode(&input); err != nil {
		return event.Event{}, parseFailure(ErrorInvalidJSON, err)
	}
	if decoder.More() {
		return event.Event{}, parseFailure(ErrorInvalidJSON, errors.New("record contains more than one JSON value"))
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return event.Event{}, parseFailure(ErrorInvalidJSON, errors.New("record contains trailing JSON value"))
		}
		return event.Event{}, parseFailure(ErrorInvalidJSON, err)
	}

	occurredAt, err := time.Parse(time.RFC3339Nano, input.Time)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidTimestamp, err)
	}
	clientIP, err := event.NormalizeAddress(input.ClientIP)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidClientIP, err)
	}
	peerIP, err := parsePeerIP(input.PeerIP)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidPeerIP, err)
	}
	status, err := parseStatus(input.Status)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidStatus, err)
	}
	method, err := parseMethod(input.Method)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidMethod, err)
	}
	uriPath, err := parsePath(input.URI)
	if err != nil {
		return event.Event{}, parseFailure(ErrorInvalidPath, err)
	}
	connectionRequests := parseConnectionRequests(input.Connection, input.ConnectionRequests)

	receivedAt := record.ReceivedAt.UTC()
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	ingestionLag := receivedAt.Sub(occurredAt.UTC())
	if ingestionLag < 0 {
		ingestionLag = 0
	}
	return event.Event{
		OccurredAt:         occurredAt.UTC(),
		ReceivedAt:         receivedAt,
		SourceID:           parser.sourceID,
		ClientIP:           clientIP,
		PeerIP:             peerIP,
		VHost:              selectVHost(input.ServerName, input.Host, parser.defaultVHost),
		Method:             method,
		URIPath:            uriPath,
		Status:             status,
		ConnectionRequests: connectionRequests,
		IngestionLag:       ingestionLag,
	}, nil
}

func parseFailure(code string, err error) error {
	return &ParseError{Code: code, Err: err}
}

func parsePeerIP(value string) (netip.Addr, error) {
	if strings.TrimSpace(value) == "" || strings.TrimSpace(value) == "-" {
		return netip.Addr{}, nil
	}
	return event.NormalizeAddress(value)
}

func parseStatus(value json.Number) (int, error) {
	status, err := value.Int64()
	if err != nil || status < 100 || status > 599 {
		return 0, errors.New("HTTP status must be an integer between 100 and 599")
	}
	return int(status), nil
}

func parseMethod(value string) (string, error) {
	method := strings.TrimSpace(value)
	if method == "" || method == "-" || len(method) > 32 {
		return "", errors.New("method is missing or too long")
	}
	for _, character := range method {
		if character > unicode.MaxASCII || !isTokenCharacter(byte(character)) {
			return "", errors.New("method is not an HTTP token")
		}
	}
	return method, nil
}

func isTokenCharacter(character byte) bool {
	if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
		return true
	}
	return strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character))
}

func parsePath(value string) (string, error) {
	uri := strings.TrimSpace(value)
	if uri == "" || uri == "-" || len(uri) > 4096 || strings.ContainsAny(uri, "\r\n\x00") {
		return "", errors.New("URI is missing or unsafe")
	}
	parsed, err := url.ParseRequestURI(uri)
	if err != nil || parsed.Path == "" || !strings.HasPrefix(parsed.Path, "/") {
		return "", errors.New("URI must contain an absolute path")
	}
	return parsed.EscapedPath(), nil
}

func parseConnectionRequests(connection, requests json.RawMessage) int {
	if len(connection) == 0 || parseOptionalPositiveInteger(connection) == "" {
		return 0
	}
	return parsePositiveInt(parseOptionalPositiveInteger(requests))
}

func parseOptionalPositiveInteger(value json.RawMessage) string {
	if len(value) == 0 {
		return ""
	}
	var text string
	if err := json.Unmarshal(value, &text); err == nil {
		return normalizedPositiveInteger(text)
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var number json.Number
	if err := decoder.Decode(&number); err != nil {
		return ""
	}
	return normalizedPositiveInteger(number.String())
}

func normalizedPositiveInteger(text string) string {
	text = strings.TrimSpace(text)
	if text == "" || text == "-" || len(text) > 20 {
		return ""
	}
	for _, character := range text {
		if character < '0' || character > '9' {
			return ""
		}
	}
	if _, err := strconv.ParseUint(text, 10, 64); err != nil {
		return ""
	}
	return text
}

func parsePositiveInt(value string) int {
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseUint(value, 10, 31)
	if err != nil || parsed == 0 {
		return 0
	}
	return int(parsed)
}

func selectVHost(serverName, host, fallback string) string {
	for _, candidate := range []string{serverName, host, fallback} {
		value := strings.TrimSpace(candidate)
		if value == "" || value == "-" || len(value) > maxVHostLength || strings.ContainsAny(value, "\r\n\x00") {
			continue
		}
		return strings.ToLower(value)
	}
	return ""
}
