package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signedManifestBytes(t *testing.T, privateKey ed25519.PrivateKey, mutate func(*Manifest)) []byte {
	t.Helper()
	manifest := testManifest()
	if mutate != nil {
		mutate(&manifest)
	}
	signed, err := SignManifest(manifest, privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	contents, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return contents
}

func manifestServer(t *testing.T, contents []byte) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(contents)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 5 * time.Second
	return server, client
}

func TestCheckerReportsStatuses(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	fixedTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name            string
		currentVersion  string
		pinnedVersion   string
		channel         string
		allowPrerelease bool
		schemaVersion   int
		arch            string
		mutate          func(*Manifest)
		wantStatus      AvailabilityStatus
		wantReason      string
	}{
		{
			name:           "up to date",
			currentVersion: "v1.2.3",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityUpToDate,
			wantReason:     ReasonUpToDate,
		},
		{
			name:           "newer available",
			currentVersion: "v1.2.0",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityAvailable,
			wantReason:     ReasonNewerAvailable,
		},
		{
			name:           "pinned running",
			currentVersion: "v1.2.3",
			pinnedVersion:  "v1.2.3",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityPinned,
			wantReason:     ReasonPinnedVersion,
		},
		{
			name:           "pinned available",
			currentVersion: "v1.2.0",
			pinnedVersion:  "v1.2.3",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityAvailable,
			wantReason:     ReasonNewerAvailable,
		},
		{
			name:           "pinned hold",
			currentVersion: "v1.2.0",
			pinnedVersion:  "v1.2.3",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			mutate:         func(m *Manifest) { m.Version = "v1.3.0" },
			wantStatus:     AvailabilityPinned,
			wantReason:     ReasonPinnedVersion,
		},
		{
			name:           "downgrade",
			currentVersion: "v1.3.0",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityIncompatible,
			wantReason:     ReasonDowngrade,
		},
		{
			name:           "channel mismatch",
			currentVersion: "v1.2.0",
			channel:        ChannelStable,
			arch:           "linux/amd64",
			mutate:         func(m *Manifest) { m.Channel = ChannelPrerelease },
			wantStatus:     AvailabilityIncompatible,
			wantReason:     ReasonChannelMismatch,
		},
		{
			name:            "prerelease allowed",
			currentVersion:  "v1.2.0",
			channel:         ChannelStable,
			allowPrerelease: true,
			arch:            "linux/amd64",
			mutate:          func(m *Manifest) { m.Channel = ChannelPrerelease },
			wantStatus:      AvailabilityAvailable,
			wantReason:      ReasonNewerAvailable,
		},
		{
			name:           "arch mismatch",
			currentVersion: "v1.2.0",
			channel:        ChannelStable,
			arch:           "linux/arm64",
			wantStatus:     AvailabilityIncompatible,
			wantReason:     ReasonArchMismatch,
		},
		{
			name:           "schema incompatible",
			currentVersion: "v1.2.0",
			channel:        ChannelStable,
			schemaVersion:  6,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityIncompatible,
			wantReason:     ReasonSchemaIncompatible,
		},
		{
			name:           "schema compatible",
			currentVersion: "v1.2.0",
			channel:        ChannelStable,
			schemaVersion:  3,
			arch:           "linux/amd64",
			wantStatus:     AvailabilityAvailable,
			wantReason:     ReasonNewerAvailable,
		},
	}

	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			contents := signedManifestBytes(t, privateKey, testCase.mutate)
			server, client := manifestServer(t, contents)
			checker, err := NewChecker(CheckerOptions{
				Client:          client,
				Now:             func() time.Time { return fixedTime },
				Source:          server.URL + "/release.json",
				Channel:         testCase.channel,
				PinnedVersion:   testCase.pinnedVersion,
				PublicKey:       publicKey,
				CurrentVersion:  testCase.currentVersion,
				SchemaVersion:   testCase.schemaVersion,
				Arch:            testCase.arch,
				AllowPrerelease: testCase.allowPrerelease,
			})
			if err != nil {
				t.Fatalf("NewChecker: %v", err)
			}
			result := checker.Check(context.Background())
			if result.Status != testCase.wantStatus || result.Reason != testCase.wantReason {
				t.Fatalf("Check() = %s/%s, want %s/%s (detail: %s)", result.Status, result.Reason, testCase.wantStatus, testCase.wantReason, result.Detail)
			}
			if !result.CheckedAt.Equal(fixedTime) {
				t.Fatalf("CheckedAt = %v, want %v", result.CheckedAt, fixedTime)
			}
		})
	}
}

func TestCheckerReportsTimeout(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		select {
		case <-request.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(server.Close)
	client := server.Client()

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
		RequestTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonRequestTimeout {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonRequestTimeout)
	}
}

func TestCheckerReportsOversizedResponse(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write(bytes.Repeat([]byte("a"), 2048))
	}))
	t.Cleanup(server.Close)
	client := server.Client()

	checker, err := NewChecker(CheckerOptions{
		Client:           client,
		Source:           server.URL + "/release.json",
		PublicKey:        publicKey,
		CurrentVersion:   "v1.2.0",
		Arch:             "linux/amd64",
		MaxManifestBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonResponseTooLarge {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonResponseTooLarge)
	}
}

func TestCheckerRejectsCrossHostRedirect(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "https://example.test/release.json", http.StatusFound)
	}))
	t.Cleanup(server.Close)
	client := server.Client()

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonRedirectRejected {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonRedirectRejected)
	}
}

func TestCheckerReportsHTTPStatus(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	client := server.Client()

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonHTTPStatus {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonHTTPStatus)
	}
}

func TestCheckerReportsInvalidManifest(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	server, client := manifestServer(t, []byte("not json"))

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonManifestInvalid {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonManifestInvalid)
	}
}

func TestCheckerReportsInvalidSignature(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	signed.Version = "v9.9.9"
	contents, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	server, client := manifestServer(t, contents)

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityError || result.Reason != ReasonSignatureInvalid {
		t.Fatalf("Check() = %s/%s, want error/%s", result.Status, result.Reason, ReasonSignatureInvalid)
	}
}

func TestCheckerReadsLocalFile(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	contents := signedManifestBytes(t, privateKey, nil)
	path := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	for name, source := range map[string]string{
		"absolute path": path,
		"file URL":      "file://" + path,
	} {
		source := source
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checker, err := NewChecker(CheckerOptions{
				Client:         &http.Client{},
				Source:         source,
				PublicKey:      publicKey,
				CurrentVersion: "v1.2.0",
				Arch:           "linux/amd64",
			})
			if err != nil {
				t.Fatalf("NewChecker: %v", err)
			}
			result := checker.Check(context.Background())
			if result.Status != AvailabilityAvailable || result.Reason != ReasonNewerAvailable {
				t.Fatalf("Check() = %s/%s, want available/%s", result.Status, result.Reason, ReasonNewerAvailable)
			}
		})
	}
}

func TestCheckerTreatsDevVersionAsPrerelease(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	contents := signedManifestBytes(t, privateKey, nil)
	server, client := manifestServer(t, contents)

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "dev",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	result := checker.Check(context.Background())
	if result.Status != AvailabilityAvailable || result.Reason != ReasonNewerAvailable {
		t.Fatalf("Check() = %s/%s, want available/%s", result.Status, result.Reason, ReasonNewerAvailable)
	}
}

func TestCheckerIsRepeatable(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	contents := signedManifestBytes(t, privateKey, nil)
	server, client := manifestServer(t, contents)

	checker, err := NewChecker(CheckerOptions{
		Client:         client,
		Source:         server.URL + "/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	first := checker.Check(context.Background())
	second := checker.Check(context.Background())
	if first.Status != second.Status || first.Reason != second.Reason || first.ManifestVersion != second.ManifestVersion {
		t.Fatalf("Check() is not repeatable: %#v vs %#v", first, second)
	}
}

func TestCheckerDerivesBundleSourceAndOpensLocalBundle(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	contents := signedManifestBytes(t, privateKey, nil)
	directory := t.TempDir()
	manifestPath := filepath.Join(directory, "release.json")
	if err := os.WriteFile(manifestPath, contents, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	bundlePath := filepath.Join(directory, "nginx-guard-v1.2.3-linux-amd64.tar.gz")
	if err := os.WriteFile(bundlePath, []byte("bundle-bytes"), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	checker, err := NewChecker(CheckerOptions{
		Client:         &http.Client{},
		Source:         manifestPath,
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	availability, manifest := checker.CheckWithManifest(context.Background())
	if availability.Status != AvailabilityAvailable || manifest.Version != "v1.2.3" {
		t.Fatalf("CheckWithManifest() = %#v, %#v", availability, manifest)
	}
	source, err := checker.BundleSource(manifest)
	if err != nil {
		t.Fatalf("BundleSource() returned an error: %v", err)
	}
	if source != bundlePath {
		t.Fatalf("BundleSource() = %q, want %q", source, bundlePath)
	}
	reader, err := checker.OpenBundle(context.Background(), manifest)
	if err != nil {
		t.Fatalf("OpenBundle() returned an error: %v", err)
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil || string(body) != "bundle-bytes" {
		t.Fatalf("OpenBundle() body = %q, %v", body, err)
	}
}

func TestCheckerDerivesHTTPSBundleSource(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	checker, err := NewChecker(CheckerOptions{
		Client:         &http.Client{},
		Source:         "https://releases.example.test/nginx-guard/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	source, err := checker.BundleSource(Manifest{Version: "v1.2.3", Arch: "linux/amd64"})
	if err != nil {
		t.Fatalf("BundleSource() returned an error: %v", err)
	}
	if source != "https://releases.example.test/nginx-guard/nginx-guard-v1.2.3-linux-amd64.tar.gz" {
		t.Fatalf("BundleSource() = %q", source)
	}
}

func TestNewCheckerValidation(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	valid := CheckerOptions{
		Client:         &http.Client{},
		Source:         "https://releases.example.test/release.json",
		PublicKey:      publicKey,
		CurrentVersion: "v1.2.0",
		Arch:           "linux/amd64",
	}
	if _, err := NewChecker(valid); err != nil {
		t.Fatalf("NewChecker() rejected valid options: %v", err)
	}

	cases := map[string]func(*CheckerOptions){
		"nil client":          func(o *CheckerOptions) { o.Client = nil },
		"relative source":     func(o *CheckerOptions) { o.Source = "release.json" },
		"http source":         func(o *CheckerOptions) { o.Source = "http://releases.example.test/release.json" },
		"bad channel":         func(o *CheckerOptions) { o.Channel = "nightly" },
		"bad pinned version":  func(o *CheckerOptions) { o.PinnedVersion = "latest" },
		"bad public key":      func(o *CheckerOptions) { o.PublicKey = nil },
		"bad current version": func(o *CheckerOptions) { o.CurrentVersion = "latest" },
		"oversized manifest":  func(o *CheckerOptions) { o.MaxManifestBytes = maxManifestBytesLimit + 1 },
	}
	for name, mutate := range cases {
		options := valid
		mutate(&options)
		if _, err := NewChecker(options); err == nil {
			t.Errorf("%s: NewChecker() accepted invalid options", name)
		}
	}
}
