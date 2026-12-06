// Package event defines canonical events shared by ingestion and policy code.
package event

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Event is a normalized Nginx access event. It deliberately excludes raw log lines.
type Event struct {
	OccurredAt         time.Time
	ReceivedAt         time.Time
	SourceID           string
	ClientIP           netip.Addr
	PeerIP             netip.Addr
	VHost              string
	Method             string
	URIPath            string
	Status             int
	ConnectionRequests int
	IngestionLag       time.Duration
}

// NormalizeAddress parses an address and converts IPv4-mapped IPv6 to IPv4.
func NormalizeAddress(value string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed == "-" {
		return netip.Addr{}, fmt.Errorf("address is missing")
	}

	address, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse address %q: %w", value, err)
	}

	return address.Unmap(), nil
}
