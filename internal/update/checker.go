package update

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/build"
)

const (
	// DefaultMaxManifestBytes bounds a manifest response when no explicit bound is configured.
	DefaultMaxManifestBytes int64 = 1 << 20
	// maxManifestBytesLimit is the largest accepted manifest response bound.
	maxManifestBytesLimit int64 = 16 << 20
	// DefaultRequestTimeout bounds a single manifest request.
	DefaultRequestTimeout = 30 * time.Second
	// maxRedirects bounds the redirect chain for a manifest request.
	maxRedirects = 5
)

// AvailabilityStatus is the outcome of an update check.
type AvailabilityStatus string

const (
	// AvailabilityUpToDate means the running version is the latest compatible release.
	AvailabilityUpToDate AvailabilityStatus = "up_to_date"
	// AvailabilityAvailable means a newer compatible release is available.
	AvailabilityAvailable AvailabilityStatus = "available"
	// AvailabilityPinned means a pinned version is configured and honored.
	AvailabilityPinned AvailabilityStatus = "pinned"
	// AvailabilityIncompatible means the manifest is not compatible with this host.
	AvailabilityIncompatible AvailabilityStatus = "incompatible"
	// AvailabilityError means the check could not complete.
	AvailabilityError AvailabilityStatus = "error"
)

// Stable reason codes reported with an Availability result.
const (
	ReasonUpToDate              = "up_to_date"
	ReasonNewerAvailable        = "newer_available"
	ReasonPinnedVersion         = "pinned_version"
	ReasonChannelMismatch       = "channel_mismatch"
	ReasonArchMismatch          = "arch_mismatch"
	ReasonSchemaIncompatible    = "schema_incompatible"
	ReasonDowngrade             = "downgrade"
	ReasonSourceInvalid         = "source_invalid"
	ReasonRequestTimeout        = "request_timeout"
	ReasonResponseTooLarge      = "response_too_large"
	ReasonRedirectRejected      = "redirect_rejected"
	ReasonHTTPStatus            = "http_status"
	ReasonFetchFailed           = "fetch_failed"
	ReasonManifestInvalid       = "manifest_invalid"
	ReasonSignatureInvalid      = "signature_invalid"
	ReasonCurrentVersionInvalid = "current_version_invalid"
)

var (
	errSourceInvalid    = errors.New("manifest source is invalid")
	errRequestTimeout   = errors.New("manifest request timed out")
	errResponseTooLarge = errors.New("manifest response exceeds the size bound")
	errRedirectRejected = errors.New("manifest redirect was rejected")
	errHTTPStatus       = errors.New("manifest request returned a non-success status")
	errFetchFailed      = errors.New("manifest fetch failed")
	errManifestInvalid  = errors.New("manifest is invalid")
	errSignatureInvalid = errors.New("manifest signature is invalid")
)

// Availability is the typed result of an update check. It never mutates state.
type Availability struct {
	Status          AvailabilityStatus `json:"status"`
	Reason          string             `json:"reason"`
	CurrentVersion  string             `json:"current_version"`
	ManifestVersion string             `json:"manifest_version,omitempty"`
	Channel         string             `json:"channel"`
	PinnedVersion   string             `json:"pinned_version,omitempty"`
	CheckedAt       time.Time          `json:"checked_at"`
	Detail          string             `json:"detail,omitempty"`
}

// CheckerOptions configures an update Checker.
type CheckerOptions struct {
	// Client performs HTTPS manifest requests. It should carry a request timeout.
	Client *http.Client
	// Now returns the current time; it defaults to time.Now.
	Now func() time.Time
	// Source is an HTTPS URL or an absolute local file path (or file:// URL).
	Source string
	// Channel is the configured release channel (stable or prerelease).
	Channel string
	// PinnedVersion, when set, restricts checks to that exact version.
	PinnedVersion string
	// PublicKey is the pinned Ed25519 release public key.
	PublicKey ed25519.PublicKey
	// CurrentVersion is the running version; it defaults to build.Version.
	CurrentVersion string
	// SchemaVersion is the running database schema version; zero skips the check.
	SchemaVersion int
	// Arch is the running platform (GOOS/GOARCH); it defaults to the runtime value.
	Arch string
	// AllowPrerelease accepts prerelease manifests on the stable channel.
	AllowPrerelease bool
	// MaxManifestBytes bounds the manifest response; it defaults to DefaultMaxManifestBytes.
	MaxManifestBytes int64
	// RequestTimeout bounds a single request; it defaults to DefaultRequestTimeout.
	RequestTimeout time.Duration
}

// Checker checks a manifest source for a newer compatible release.
//
// A Checker is immutable after construction and safe for concurrent use. It
// never mutates state and never applies an update.
type Checker struct {
	client           *http.Client
	now              func() time.Time
	source           string
	allowedHost      string
	channel          string
	pinnedVersion    string
	publicKey        ed25519.PublicKey
	currentVersion   string
	schemaVersion    int
	arch             string
	allowPrerelease  bool
	maxManifestBytes int64
	requestTimeout   time.Duration
}

// NewChecker validates the options and returns a Checker.
func NewChecker(options CheckerOptions) (*Checker, error) {
	if options.Client == nil {
		return nil, errors.New("update checker requires an HTTP client")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.CurrentVersion == "" {
		options.CurrentVersion = build.Version
	}
	if options.CurrentVersion == "" || options.CurrentVersion == "dev" {
		options.CurrentVersion = "0.0.0-dev"
	}
	if _, err := ParseVersion(options.CurrentVersion); err != nil {
		return nil, fmt.Errorf("current version %q: %w", options.CurrentVersion, err)
	}
	if options.Channel == "" {
		options.Channel = ChannelStable
	}
	if options.Channel != ChannelStable && options.Channel != ChannelPrerelease {
		return nil, fmt.Errorf("channel %q is unsupported", options.Channel)
	}
	if options.PinnedVersion != "" {
		if _, err := ParseVersion(options.PinnedVersion); err != nil {
			return nil, fmt.Errorf("pinned version %q: %w", options.PinnedVersion, err)
		}
	}
	if len(options.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("update checker requires a valid Ed25519 public key")
	}
	allowedHost, err := validateSource(options.Source)
	if err != nil {
		return nil, err
	}
	if options.MaxManifestBytes <= 0 {
		options.MaxManifestBytes = DefaultMaxManifestBytes
	}
	if options.MaxManifestBytes > maxManifestBytesLimit {
		return nil, fmt.Errorf("max manifest bytes must be at most %d", maxManifestBytesLimit)
	}
	if options.RequestTimeout <= 0 {
		options.RequestTimeout = DefaultRequestTimeout
	}
	if options.Arch == "" {
		options.Arch = runtime.GOOS + "/" + runtime.GOARCH
	}
	return &Checker{
		client:           options.Client,
		now:              options.Now,
		source:           options.Source,
		allowedHost:      allowedHost,
		channel:          options.Channel,
		pinnedVersion:    options.PinnedVersion,
		publicKey:        options.PublicKey,
		currentVersion:   options.CurrentVersion,
		schemaVersion:    options.SchemaVersion,
		arch:             options.Arch,
		allowPrerelease:  options.AllowPrerelease,
		maxManifestBytes: options.MaxManifestBytes,
		requestTimeout:   options.RequestTimeout,
	}, nil
}

// Check fetches, verifies, and evaluates the configured manifest source.
//
// It never mutates state and never applies an update. The returned Availability
// reports a stable status and reason code.
func (checker *Checker) Check(ctx context.Context) Availability {
	availability, _ := checker.CheckWithManifest(ctx)
	return availability
}

// CheckWithManifest fetches, verifies, and evaluates the configured manifest
// source and returns both the availability result and the verified manifest.
// The manifest is zero when the fetch or verification failed.
func (checker *Checker) CheckWithManifest(ctx context.Context) (Availability, Manifest) {
	result := Availability{
		CurrentVersion: checker.currentVersion,
		Channel:        checker.channel,
		PinnedVersion:  checker.pinnedVersion,
		CheckedAt:      checker.now().UTC(),
	}

	manifest, err := checker.fetchManifest(ctx)
	if err != nil {
		result.Status = AvailabilityError
		result.Reason = reasonForFetchError(err)
		result.Detail = fetchDetail(err)
		return result, Manifest{}
	}
	result.ManifestVersion = manifest.Version

	return checker.evaluate(result, manifest), manifest
}

// Manifest fetches, parses, validates, and verifies the configured manifest
// source and returns the verified manifest. It never mutates state and never
// applies an update. The returned error is a stable, non-sensitive sentinel.
func (checker *Checker) Manifest(ctx context.Context) (Manifest, error) {
	return checker.fetchManifest(ctx)
}

// fetchManifest fetches, parses, validates, and verifies the manifest source.
func (checker *Checker) fetchManifest(ctx context.Context) (Manifest, error) {
	checkCtx, cancel := context.WithTimeout(ctx, checker.requestTimeout)
	defer cancel()

	contents, err := checker.fetch(checkCtx)
	if err != nil {
		return Manifest{}, err
	}

	manifest, err := ParseManifest(contents)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", errManifestInvalid, err)
	}
	if err := manifest.Validate(); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", errManifestInvalid, err)
	}
	if err := VerifyManifest(manifest, checker.publicKey); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", errSignatureInvalid, err)
	}
	return manifest, nil
}

func (checker *Checker) evaluate(result Availability, manifest Manifest) Availability {
	if !checker.channelAccepts(manifest.Channel) {
		result.Status = AvailabilityIncompatible
		result.Reason = ReasonChannelMismatch
		result.Detail = fmt.Sprintf("manifest channel %q is not accepted by configured channel %q", manifest.Channel, checker.channel)
		return result
	}
	if manifest.Arch != checker.arch {
		result.Status = AvailabilityIncompatible
		result.Reason = ReasonArchMismatch
		result.Detail = fmt.Sprintf("manifest arch %q does not match %q", manifest.Arch, checker.arch)
		return result
	}
	if checker.schemaVersion > 0 && (checker.schemaVersion < manifest.MinSchemaVersion || checker.schemaVersion > manifest.MaxSchemaVersion) {
		result.Status = AvailabilityIncompatible
		result.Reason = ReasonSchemaIncompatible
		result.Detail = fmt.Sprintf("running schema %d is outside manifest range [%d, %d]", checker.schemaVersion, manifest.MinSchemaVersion, manifest.MaxSchemaVersion)
		return result
	}

	if err := CheckCompatibility(manifest, checker.currentVersion, checker.pinnedVersion); err != nil {
		if checker.pinnedVersion != "" {
			result.Status = AvailabilityPinned
			result.Reason = ReasonPinnedVersion
			result.Detail = "manifest does not offer the pinned version"
		} else {
			result.Status = AvailabilityIncompatible
			result.Reason = ReasonDowngrade
			result.Detail = "manifest version is older than the running version"
		}
		return result
	}

	candidate, err := ParseVersion(manifest.Version)
	if err != nil {
		result.Status = AvailabilityError
		result.Reason = ReasonManifestInvalid
		result.Detail = "manifest version could not be parsed"
		return result
	}
	current, err := ParseVersion(checker.currentVersion)
	if err != nil {
		result.Status = AvailabilityError
		result.Reason = ReasonCurrentVersionInvalid
		result.Detail = "running version could not be parsed"
		return result
	}

	if checker.pinnedVersion != "" {
		if CompareVersions(candidate, current) == 0 {
			result.Status = AvailabilityPinned
			result.Reason = ReasonPinnedVersion
			result.Detail = "running the pinned version"
		} else {
			result.Status = AvailabilityAvailable
			result.Reason = ReasonNewerAvailable
			result.Detail = fmt.Sprintf("pinned version %q is available", manifest.Version)
		}
		return result
	}

	if CompareVersions(candidate, current) == 0 {
		result.Status = AvailabilityUpToDate
		result.Reason = ReasonUpToDate
		result.Detail = "running the latest version"
	} else {
		result.Status = AvailabilityAvailable
		result.Reason = ReasonNewerAvailable
		result.Detail = fmt.Sprintf("version %q is newer than %q", manifest.Version, checker.currentVersion)
	}
	return result
}

func (checker *Checker) channelAccepts(manifestChannel string) bool {
	switch manifestChannel {
	case ChannelStable:
		return true
	case ChannelPrerelease:
		return checker.channel == ChannelPrerelease || checker.allowPrerelease
	default:
		return false
	}
}

func (checker *Checker) fetch(ctx context.Context) ([]byte, error) {
	if strings.HasPrefix(checker.source, "https://") {
		return checker.fetchHTTPS(ctx)
	}
	return checker.readLocalFile()
}

func (checker *Checker) fetchHTTPS(ctx context.Context) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checker.source, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSourceInvalid, err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := checker.httpClient().Do(request)
	if err != nil {
		return nil, classifyRequestError(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", errHTTPStatus, response.StatusCode)
	}
	return readBounded(response.Body, checker.maxManifestBytes)
}

func (checker *Checker) readLocalFile() ([]byte, error) {
	path := checker.source
	if strings.HasPrefix(path, "file://") {
		parsed, err := url.Parse(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errSourceInvalid, err)
		}
		path = parsed.Path
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFetchFailed, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: manifest source is not a regular file", errSourceInvalid)
	}
	if info.Size() > checker.maxManifestBytes {
		return nil, errResponseTooLarge
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFetchFailed, err)
	}
	defer file.Close()
	return readBounded(file, checker.maxManifestBytes)
}

// httpClient returns a copy of the injected client with a host-restricted
// redirect policy. The injected client's transport and timeout are preserved.
func (checker *Checker) httpClient() *http.Client {
	client := *checker.client
	client.CheckRedirect = checker.redirectPolicy()
	return &client
}

// bundleHTTPClient returns a copy of the injected client without an overall
// timeout so a large bundle can stream, while keeping the host-restricted
// redirect policy. The caller bounds the download with its context.
func (checker *Checker) bundleHTTPClient() *http.Client {
	client := *checker.client
	client.Timeout = 0
	client.CheckRedirect = checker.redirectPolicy()
	return &client
}

func (checker *Checker) redirectPolicy() func(*http.Request, []*http.Request) error {
	allowedHost := checker.allowedHost
	return func(request *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("%w: too many redirects", errRedirectRejected)
		}
		if request.URL.Scheme != "https" {
			return fmt.Errorf("%w: non-HTTPS redirect", errRedirectRejected)
		}
		if request.URL.Host != allowedHost {
			return fmt.Errorf("%w: redirect to a different host", errRedirectRejected)
		}
		return nil
	}
}

// BundleSource returns the release bundle location derived from the manifest
// source and the verified manifest. The bundle is expected next to the manifest
// source with the conventional release asset name
// nginx-guard-<version>-<arch>.tar.gz. The bundle is verified against the
// signed manifest by the stager; this method only derives the location.
func (checker *Checker) BundleSource(manifest Manifest) (string, error) {
	if manifest.Version == "" || strings.ContainsAny(manifest.Version, "/\\") || strings.ContainsRune(manifest.Version, 0) {
		return "", errors.New("manifest version is not a safe path segment")
	}
	arch := strings.ReplaceAll(manifest.Arch, "/", "-")
	if arch == "" || strings.ContainsAny(arch, "/\\") || strings.ContainsRune(arch, 0) {
		return "", errors.New("manifest arch is not a safe path segment")
	}
	name := "nginx-guard-" + manifest.Version + "-" + arch + ".tar.gz"
	if strings.HasPrefix(checker.source, "https://") {
		parsed, err := url.Parse(checker.source)
		if err != nil {
			return "", fmt.Errorf("%w: %v", errSourceInvalid, err)
		}
		parsed.Path = path.Join(path.Dir(parsed.Path), name)
		parsed.RawQuery = ""
		parsed.Fragment = ""
		return parsed.String(), nil
	}
	source := checker.source
	if strings.HasPrefix(source, "file://") {
		parsed, err := url.Parse(source)
		if err != nil {
			return "", fmt.Errorf("%w: %v", errSourceInvalid, err)
		}
		source = parsed.Path
	}
	return filepath.Join(filepath.Dir(source), name), nil
}

// OpenBundle opens the release bundle for a verified manifest from the derived
// bundle source. The caller must close the returned reader. Remote bundles use
// the same HTTPS-only, host-restricted redirect policy as the manifest; the
// stager enforces the bundle size bound and verifies every artifact checksum.
func (checker *Checker) OpenBundle(ctx context.Context, manifest Manifest) (io.ReadCloser, error) {
	source, err := checker.BundleSource(manifest)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(source, "https://") {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errSourceInvalid, err)
		}
		response, err := checker.bundleHTTPClient().Do(request)
		if err != nil {
			return nil, classifyRequestError(err)
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			return nil, fmt.Errorf("%w: status %d", errHTTPStatus, response.StatusCode)
		}
		return response.Body, nil
	}
	info, err := os.Lstat(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFetchFailed, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: bundle source is not a regular file", errSourceInvalid)
	}
	file, err := os.Open(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFetchFailed, err)
	}
	return file, nil
}

func readBounded(reader io.Reader, maxBytes int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errFetchFailed, err)
	}
	if int64(len(body)) > maxBytes {
		return nil, errResponseTooLarge
	}
	return body, nil
}

func classifyRequestError(err error) error {
	if errors.Is(err, errRedirectRejected) {
		return fmt.Errorf("%w: %v", errRedirectRejected, err)
	}
	if isTimeout(err) {
		return fmt.Errorf("%w: %v", errRequestTimeout, err)
	}
	return fmt.Errorf("%w: %v", errFetchFailed, err)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func reasonForFetchError(err error) string {
	switch {
	case errors.Is(err, errSourceInvalid):
		return ReasonSourceInvalid
	case errors.Is(err, errRequestTimeout):
		return ReasonRequestTimeout
	case errors.Is(err, errResponseTooLarge):
		return ReasonResponseTooLarge
	case errors.Is(err, errRedirectRejected):
		return ReasonRedirectRejected
	case errors.Is(err, errHTTPStatus):
		return ReasonHTTPStatus
	case errors.Is(err, errManifestInvalid):
		return ReasonManifestInvalid
	case errors.Is(err, errSignatureInvalid):
		return ReasonSignatureInvalid
	default:
		return ReasonFetchFailed
	}
}

// fetchDetail returns a stable, non-sensitive description of a fetch failure.
// It deliberately omits the raw error so the manifest URL is never exposed.
func fetchDetail(err error) string {
	switch {
	case errors.Is(err, errSourceInvalid):
		return "manifest source is invalid"
	case errors.Is(err, errRequestTimeout):
		return "manifest request timed out"
	case errors.Is(err, errResponseTooLarge):
		return "manifest response exceeds the size bound"
	case errors.Is(err, errRedirectRejected):
		return "manifest redirect was rejected"
	case errors.Is(err, errHTTPStatus):
		return "manifest request returned a non-success status"
	case errors.Is(err, errManifestInvalid):
		return "manifest is invalid"
	case errors.Is(err, errSignatureInvalid):
		return "manifest signature is invalid"
	default:
		return "manifest fetch failed"
	}
}

// validateSource validates a manifest source and returns the allowed HTTPS host.
func validateSource(source string) (string, error) {
	if strings.HasPrefix(source, "https://") {
		parsed, err := url.Parse(source)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("%w: %v", errSourceInvalid, err)
		}
		return parsed.Host, nil
	}
	if strings.HasPrefix(source, "file://") {
		parsed, err := url.Parse(source)
		if err != nil || !filepath.IsAbs(parsed.Path) {
			return "", fmt.Errorf("%w: file URL must reference an absolute path", errSourceInvalid)
		}
		return "", nil
	}
	if filepath.IsAbs(source) {
		return "", nil
	}
	return "", fmt.Errorf("%w: source must be an https URL or an absolute path", errSourceInvalid)
}
