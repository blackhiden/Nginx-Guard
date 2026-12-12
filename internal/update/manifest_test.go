package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func testManifest() Manifest {
	return Manifest{
		SchemaVersion:    ManifestSchemaVersion,
		Version:          "v1.2.3",
		Commit:           "0123456789abcdef",
		BuildDate:        "2026-12-13T00:00:00Z",
		Channel:          ChannelStable,
		MinSchemaVersion: 1,
		MaxSchemaVersion: 5,
		Arch:             "linux/amd64",
		Artifacts: []Artifact{
			{Name: "bin/nginx-guard", SHA256: strings.Repeat("a", 64), Size: 1024},
			{Name: "bin/nginx-guardd", SHA256: strings.Repeat("b", 64), Size: 2048},
		},
	}
}

func testKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return publicKey, privateKey
}

func TestManifestCanonicalBytesAreStable(t *testing.T) {
	t.Parallel()

	manifest := testManifest()
	first, err := manifest.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	reordered := testManifest()
	reordered.Artifacts[0], reordered.Artifacts[1] = reordered.Artifacts[1], reordered.Artifacts[0]
	second, err := reordered.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("canonical bytes depend on artifact order:\n%s\n%s", first, second)
	}
	if strings.Contains(string(first), "signature") {
		t.Fatal("canonical bytes must not include the signature field")
	}
}

func TestManifestSignAndVerify(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if signed.Signature == "" {
		t.Fatal("signed manifest has no signature")
	}
	if err := signed.VerifySignature(publicKey); err != nil {
		t.Fatalf("verify signature: %v", err)
	}
}

func TestManifestVerifyRejectsTamperedPayload(t *testing.T) {
	t.Parallel()

	publicKey, privateKey := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	signed.Version = "v9.9.9"
	if err := signed.VerifySignature(publicKey); err == nil {
		t.Fatal("tampered manifest signature verified")
	}
}

func TestManifestVerifyRejectsWrongKey(t *testing.T) {
	t.Parallel()

	_, privateKey := testKeyPair(t)
	otherPublicKey, _ := testKeyPair(t)
	signed, err := SignManifest(testManifest(), privateKey)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if err := signed.VerifySignature(otherPublicKey); err == nil {
		t.Fatal("manifest verified with the wrong public key")
	}
}

func TestManifestValidate(t *testing.T) {
	t.Parallel()

	valid := testManifest()
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	cases := map[string]func(*Manifest){
		"schema version":   func(m *Manifest) { m.SchemaVersion = 2 },
		"version":          func(m *Manifest) { m.Version = "not-a-version" },
		"channel":          func(m *Manifest) { m.Channel = "nightly" },
		"arch":             func(m *Manifest) { m.Arch = "" },
		"schema range":     func(m *Manifest) { m.MaxSchemaVersion = 0 },
		"no artifacts":     func(m *Manifest) { m.Artifacts = nil },
		"traversal":        func(m *Manifest) { m.Artifacts[0].Name = "../etc/passwd" },
		"absolute":         func(m *Manifest) { m.Artifacts[0].Name = "/etc/passwd" },
		"duplicate":        func(m *Manifest) { m.Artifacts[1].Name = m.Artifacts[0].Name },
		"bad sha256":       func(m *Manifest) { m.Artifacts[0].SHA256 = "xyz" },
		"uppercase sha256": func(m *Manifest) { m.Artifacts[0].SHA256 = strings.Repeat("A", 64) },
		"zero size":        func(m *Manifest) { m.Artifacts[0].Size = 0 },
	}
	for name, mutate := range cases {
		manifest := testManifest()
		mutate(&manifest)
		if err := manifest.Validate(); err == nil {
			t.Errorf("%s: invalid manifest accepted", name)
		}
	}
}

func TestParseManifestRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	contents := []byte(`{"schema_version":1,"version":"v1.2.3","commit":"c","build_date":"d","channel":"stable","min_schema_version":1,"max_schema_version":5,"arch":"linux/amd64","artifacts":[],"signature":"","unexpected":true}`)
	if _, err := ParseManifest(contents); err == nil {
		t.Fatal("manifest with unknown field was accepted")
	}
}

func TestParsePublicKey(t *testing.T) {
	t.Parallel()

	publicKey, _ := testKeyPair(t)
	encoded := base64.StdEncoding.EncodeToString(publicKey)
	parsed, err := ParsePublicKey(encoded)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if !parsed.Equal(publicKey) {
		t.Fatal("parsed public key does not match")
	}
	if _, err := ParsePublicKey("not-base64"); err == nil {
		t.Fatal("invalid public key was accepted")
	}
}

func TestParseVersion(t *testing.T) {
	t.Parallel()

	cases := map[string]Version{
		"v1.2.3":       {Major: 1, Minor: 2, Patch: 3},
		"1.2.3":        {Major: 1, Minor: 2, Patch: 3},
		"v1.2.3-rc.1":  {Major: 1, Minor: 2, Patch: 3, Prerelease: "rc.1"},
		"v1.2.3+build": {Major: 1, Minor: 2, Patch: 3},
	}
	for input, expected := range cases {
		parsed, err := ParseVersion(input)
		if err != nil {
			t.Errorf("ParseVersion(%q) returned an error: %v", input, err)
			continue
		}
		if parsed != expected {
			t.Errorf("ParseVersion(%q) = %#v, want %#v", input, parsed, expected)
		}
	}
	for _, input := range []string{"", "v1.2", "v1.2.3.4", "v1.x.3", "latest"} {
		if _, err := ParseVersion(input); err == nil {
			t.Errorf("ParseVersion(%q) accepted an invalid version", input)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		left, right string
		want        int
	}{
		{"v1.2.3", "v1.2.3", 0},
		{"v1.2.4", "v1.2.3", 1},
		{"v1.3.0", "v1.2.9", 1},
		{"v2.0.0", "v1.9.9", 1},
		{"v1.2.3", "v1.2.4", -1},
		{"v1.2.3-rc.1", "v1.2.3", -1},
		{"v1.2.3", "v1.2.3-rc.1", 1},
		{"v1.2.3-rc.1", "v1.2.3-rc.2", -1},
		{"v1.2.3-rc.2", "v1.2.3-rc.10", -1},
		{"v1.2.3-alpha", "v1.2.3-beta", -1},
	}
	for _, testCase := range cases {
		left, err := ParseVersion(testCase.left)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", testCase.left, err)
		}
		right, err := ParseVersion(testCase.right)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", testCase.right, err)
		}
		if got := CompareVersions(left, right); got != testCase.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", testCase.left, testCase.right, got, testCase.want)
		}
	}
}

func TestCheckCompatibility(t *testing.T) {
	t.Parallel()

	manifest := testManifest()
	manifest.Version = "v1.2.3"
	if err := CheckCompatibility(manifest, "v1.2.0", ""); err != nil {
		t.Fatalf("CheckCompatibility() rejected an upgrade: %v", err)
	}
	if err := CheckCompatibility(manifest, "v1.2.3", ""); err != nil {
		t.Fatalf("CheckCompatibility() rejected the same version: %v", err)
	}
	if err := CheckCompatibility(manifest, "v1.3.0", ""); err == nil {
		t.Fatal("CheckCompatibility() accepted a downgrade")
	}
	if err := CheckCompatibility(manifest, "v1.3.0", "v1.2.3"); err != nil {
		t.Fatalf("CheckCompatibility() rejected a pinned downgrade: %v", err)
	}
	if err := CheckCompatibility(manifest, "v1.3.0", "v1.2.4"); err == nil {
		t.Fatal("CheckCompatibility() accepted a mismatched pinned version")
	}
}
