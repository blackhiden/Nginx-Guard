// Package update defines the signed release manifest and its verification contract.
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// ManifestSchemaVersion is the supported release manifest schema version.
	ManifestSchemaVersion = 1
	// ChannelStable is the default release channel.
	ChannelStable = "stable"
	// ChannelPrerelease is the opt-in prerelease channel.
	ChannelPrerelease = "prerelease"
)

// Artifact describes one file inside a release bundle.
type Artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the signed description of a complete nginx-guard release.
//
// Signature is a detached Ed25519 signature over the canonical manifest bytes
// (the manifest with Signature omitted). It is never part of the signed payload.
type Manifest struct {
	SchemaVersion    int        `json:"schema_version"`
	Version          string     `json:"version"`
	Commit           string     `json:"commit"`
	BuildDate        string     `json:"build_date"`
	Channel          string     `json:"channel"`
	MinSchemaVersion int        `json:"min_schema_version"`
	MaxSchemaVersion int        `json:"max_schema_version"`
	Arch             string     `json:"arch"`
	Artifacts        []Artifact `json:"artifacts"`
	Signature        string     `json:"signature"`
}

// canonicalManifest is the signed payload: the manifest without its signature.
// Field order is fixed so the encoding is deterministic across builds.
type canonicalManifest struct {
	SchemaVersion    int        `json:"schema_version"`
	Version          string     `json:"version"`
	Commit           string     `json:"commit"`
	BuildDate        string     `json:"build_date"`
	Channel          string     `json:"channel"`
	MinSchemaVersion int        `json:"min_schema_version"`
	MaxSchemaVersion int        `json:"max_schema_version"`
	Arch             string     `json:"arch"`
	Artifacts        []Artifact `json:"artifacts"`
}

// CanonicalBytes returns the deterministic bytes that are signed and verified.
// Artifacts are sorted by name so the encoding does not depend on input order.
func (manifest Manifest) CanonicalBytes() ([]byte, error) {
	artifacts := make([]Artifact, len(manifest.Artifacts))
	copy(artifacts, manifest.Artifacts)
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	return canonicalJSON(canonicalManifest{
		SchemaVersion:    manifest.SchemaVersion,
		Version:          manifest.Version,
		Commit:           manifest.Commit,
		BuildDate:        manifest.BuildDate,
		Channel:          manifest.Channel,
		MinSchemaVersion: manifest.MinSchemaVersion,
		MaxSchemaVersion: manifest.MaxSchemaVersion,
		Arch:             manifest.Arch,
		Artifacts:        artifacts,
	})
}

// VerifySignature checks the detached Ed25519 signature over the canonical bytes.
func (manifest Manifest) VerifySignature(publicKey ed25519.PublicKey) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(manifest.Signature))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("invalid manifest signature encoding")
	}
	payload, err := manifest.CanonicalBytes()
	if err != nil {
		return fmt.Errorf("encode canonical manifest: %w", err)
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return errors.New("manifest signature verification failed")
	}
	return nil
}

// SignManifest returns a copy of the manifest with a detached Ed25519 signature.
func SignManifest(manifest Manifest, privateKey ed25519.PrivateKey) (Manifest, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return Manifest{}, errors.New("invalid Ed25519 private key")
	}
	payload, err := manifest.CanonicalBytes()
	if err != nil {
		return Manifest{}, fmt.Errorf("encode canonical manifest: %w", err)
	}
	manifest.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
	return manifest, nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key")
	}
	return ed25519.PublicKey(decoded), nil
}

// ParseManifest strictly decodes a manifest, rejecting unknown fields.
func ParseManifest(contents []byte) (Manifest, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return Manifest{}, errors.New("manifest must contain one JSON object")
	}
	return manifest, nil
}

// Version is a parsed semantic version.
type Version struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// ParseVersion parses a semantic version with an optional leading "v".
func ParseVersion(value string) (Version, error) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "v")
	if value == "" {
		return Version{}, errors.New("version is empty")
	}
	build := strings.SplitN(value, "+", 2)[0]
	core := build
	prerelease := ""
	if parts := strings.SplitN(build, "-", 2); len(parts) == 2 {
		core = parts[0]
		prerelease = parts[1]
	}
	segments := strings.Split(core, ".")
	if len(segments) != 3 {
		return Version{}, errors.New("version must have major.minor.patch")
	}
	numbers := make([]int, 3)
	for index, segment := range segments {
		number, err := strconv.Atoi(segment)
		if err != nil || number < 0 {
			return Version{}, errors.New("version segments must be non-negative integers")
		}
		numbers[index] = number
	}
	return Version{Major: numbers[0], Minor: numbers[1], Patch: numbers[2], Prerelease: prerelease}, nil
}

// CompareVersions returns -1, 0, or 1 for left compared with right.
func CompareVersions(left, right Version) int {
	if left.Major != right.Major {
		return compareInt(left.Major, right.Major)
	}
	if left.Minor != right.Minor {
		return compareInt(left.Minor, right.Minor)
	}
	if left.Patch != right.Patch {
		return compareInt(left.Patch, right.Patch)
	}
	return comparePrerelease(left.Prerelease, right.Prerelease)
}

// IsNewer reports whether candidate is newer than current.
func IsNewer(candidate, current Version) bool {
	return CompareVersions(candidate, current) > 0
}

// CheckCompatibility rejects a downgrade unless the pinned version matches.
func CheckCompatibility(manifest Manifest, currentVersion, pinnedVersion string) error {
	candidate, err := ParseVersion(manifest.Version)
	if err != nil {
		return fmt.Errorf("parse manifest version: %w", err)
	}
	current, err := ParseVersion(currentVersion)
	if err != nil {
		return fmt.Errorf("parse current version: %w", err)
	}
	if pinnedVersion != "" {
		pinned, err := ParseVersion(pinnedVersion)
		if err != nil {
			return fmt.Errorf("parse pinned version: %w", err)
		}
		if CompareVersions(candidate, pinned) != 0 {
			return errors.New("manifest version does not match the pinned version")
		}
		return nil
	}
	if CompareVersions(candidate, current) < 0 {
		return errors.New("manifest version is older than the running version")
	}
	return nil
}

func compareInt(left, right int) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}

func comparePrerelease(left, right string) int {
	if left == right {
		return 0
	}
	if left == "" {
		return 1
	}
	if right == "" {
		return -1
	}
	leftParts := strings.Split(left, ".")
	rightParts := strings.Split(right, ".")
	for index := 0; index < len(leftParts) && index < len(rightParts); index++ {
		leftPart := leftParts[index]
		rightPart := rightParts[index]
		leftNumber, leftErr := strconv.Atoi(leftPart)
		rightNumber, rightErr := strconv.Atoi(rightPart)
		switch {
		case leftErr == nil && rightErr == nil:
			if leftNumber != rightNumber {
				return compareInt(leftNumber, rightNumber)
			}
		case leftErr == nil:
			return -1
		case rightErr == nil:
			return 1
		default:
			if leftPart != rightPart {
				if leftPart < rightPart {
					return -1
				}
				return 1
			}
		}
	}
	return compareInt(len(leftParts), len(rightParts))
}

// Validate checks the manifest fields without verifying the signature.
func (manifest Manifest) Validate() error {
	var validationErrors []error
	if manifest.SchemaVersion != ManifestSchemaVersion {
		validationErrors = append(validationErrors, fmt.Errorf("schema_version must be %d", ManifestSchemaVersion))
	}
	if !validVersion(manifest.Version) {
		validationErrors = append(validationErrors, errors.New("version must be a semantic version"))
	}
	if manifest.Channel != ChannelStable && manifest.Channel != ChannelPrerelease {
		validationErrors = append(validationErrors, fmt.Errorf("channel must be %q or %q", ChannelStable, ChannelPrerelease))
	}
	if manifest.Arch == "" || strings.ContainsAny(manifest.Arch, "\r\n\x00") {
		validationErrors = append(validationErrors, errors.New("arch is required"))
	}
	if manifest.MinSchemaVersion <= 0 || manifest.MaxSchemaVersion < manifest.MinSchemaVersion {
		validationErrors = append(validationErrors, errors.New("min_schema_version and max_schema_version are invalid"))
	}
	if len(manifest.Artifacts) == 0 {
		validationErrors = append(validationErrors, errors.New("at least one artifact is required"))
	}
	seen := make(map[string]struct{}, len(manifest.Artifacts))
	for index, artifact := range manifest.Artifacts {
		prefix := fmt.Sprintf("artifacts[%d]", index)
		if !validArtifactName(artifact.Name) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name is not a safe relative path", prefix))
		}
		if _, duplicate := seen[artifact.Name]; duplicate {
			validationErrors = append(validationErrors, fmt.Errorf("%s.name %q is duplicated", prefix, artifact.Name))
		}
		seen[artifact.Name] = struct{}{}
		if !validSHA256(artifact.SHA256) {
			validationErrors = append(validationErrors, fmt.Errorf("%s.sha256 must be 64 lowercase hex characters", prefix))
		}
		if artifact.Size <= 0 {
			validationErrors = append(validationErrors, fmt.Errorf("%s.size must be positive", prefix))
		}
	}
	return errors.Join(validationErrors...)
}

func canonicalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func validVersion(value string) bool {
	value = strings.TrimPrefix(value, "v")
	if value == "" {
		return false
	}
	parts := strings.SplitN(value, "+", 2)
	core := strings.SplitN(parts[0], "-", 2)[0]
	segments := strings.Split(core, ".")
	if len(segments) != 3 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		for _, character := range segment {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func validArtifactName(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	if strings.HasPrefix(value, "/") || strings.Contains(value, "\\") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return !strings.ContainsAny(value, "\r\n\x00")
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}
