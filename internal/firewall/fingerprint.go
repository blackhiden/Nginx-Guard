package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// Fingerprint returns a stable digest for explicit authorization of one complete typed plan.
func (plan Plan) Fingerprint() (string, error) {
	if err := plan.Validate(); err != nil {
		return "", fmt.Errorf("validate firewall plan: %w", err)
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return "", fmt.Errorf("encode firewall plan: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
