// Command nginx-guard-release generates and verifies the signed release manifest.
//
// It reuses the manifest schema and signing contract in internal/update so the
// release pipeline and the daemon verify the same bytes. The command is a build
// tool: it is not part of the installed release bundle.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nginx-guard/nginx-guard/internal/update"
)

const (
	defaultManifestName  = "release.json"
	defaultSignatureName = "release.json.sig"
	defaultMaxFileBytes  = 268435456
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "sign":
		err = runSign(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nginx-guard-release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  nginx-guard-release sign --dir DIR --version VERSION [options]
  nginx-guard-release verify --dir DIR [options]

sign options:
  --commit STRING          source commit (default "unknown")
  --build-date STRING      build timestamp (default "unknown")
  --channel STRING         stable or prerelease (default "stable")
  --arch STRING            target architecture (default "linux/amd64")
  --min-schema INT         minimum compatible schema version (default 1)
  --max-schema INT         maximum compatible schema version (default 5)
  --key-file PATH          base64 Ed25519 private key file (default: NGINX_GUARD_SIGNING_KEY_FILE)
  --output PATH            manifest path (default DIR/release.json)
  --signature-output PATH  detached signature path (default DIR/release.json.sig)

verify options:
  --public-key STRING      base64 Ed25519 public key (default: NGINX_GUARD_PUBLIC_KEY)
  --key-file PATH          base64 Ed25519 private key file used to derive the public key
  --require-signature      fail when the manifest is unsigned
  --max-bytes INT          per-artifact size bound (default 268435456)
`)
}

func runSign(args []string) error {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	directory := flags.String("dir", "", "bundle directory")
	version := flags.String("version", "", "release version")
	commit := flags.String("commit", "unknown", "source commit")
	buildDate := flags.String("build-date", "unknown", "build timestamp")
	channel := flags.String("channel", update.ChannelStable, "release channel")
	arch := flags.String("arch", "linux/amd64", "target architecture")
	minSchema := flags.Int("min-schema", 1, "minimum compatible schema version")
	maxSchema := flags.Int("max-schema", 5, "maximum compatible schema version")
	keyFile := flags.String("key-file", os.Getenv("NGINX_GUARD_SIGNING_KEY_FILE"), "private key file")
	output := flags.String("output", "", "manifest output path")
	signatureOutput := flags.String("signature-output", "", "signature output path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *directory == "" || *version == "" {
		return errors.New("--dir and --version are required")
	}
	if *output == "" {
		*output = filepath.Join(*directory, defaultManifestName)
	}
	if *signatureOutput == "" {
		*signatureOutput = filepath.Join(*directory, defaultSignatureName)
	}

	artifacts, err := collectArtifacts(*directory, *output, *signatureOutput)
	if err != nil {
		return err
	}
	manifest := update.Manifest{
		SchemaVersion:    update.ManifestSchemaVersion,
		Version:          *version,
		Commit:           *commit,
		BuildDate:        *buildDate,
		Channel:          *channel,
		MinSchemaVersion: *minSchema,
		MaxSchemaVersion: *maxSchema,
		Arch:             *arch,
		Artifacts:        artifacts,
	}
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("validate manifest: %w", err)
	}

	if *keyFile != "" {
		privateKey, err := readPrivateKey(*keyFile)
		if err != nil {
			return err
		}
		manifest, err = update.SignManifest(manifest, privateKey)
		if err != nil {
			return fmt.Errorf("sign manifest: %w", err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "nginx-guard-release: no signing key provided; writing an unsigned manifest")
	}

	if err := writeManifest(*output, manifest); err != nil {
		return err
	}
	if manifest.Signature != "" {
		if err := os.WriteFile(*signatureOutput, []byte(manifest.Signature+"\n"), 0o644); err != nil {
			return fmt.Errorf("write signature: %w", err)
		}
	}
	return nil
}

func runVerify(args []string) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	directory := flags.String("dir", "", "bundle directory")
	publicKey := flags.String("public-key", os.Getenv("NGINX_GUARD_PUBLIC_KEY"), "base64 public key")
	keyFile := flags.String("key-file", os.Getenv("NGINX_GUARD_SIGNING_KEY_FILE"), "private key file")
	requireSignature := flags.Bool("require-signature", false, "require a signed manifest")
	maxBytes := flags.Int64("max-bytes", defaultMaxFileBytes, "per-artifact size bound")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *directory == "" {
		return errors.New("--dir is required")
	}
	manifestPath := filepath.Join(*directory, defaultManifestName)
	signaturePath := filepath.Join(*directory, defaultSignatureName)

	contents, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	manifest, err := update.ParseManifest(contents)
	if err != nil {
		return err
	}

	detached, err := os.ReadFile(signaturePath)
	switch {
	case err == nil:
		signature := strings.TrimSpace(string(detached))
		if manifest.Signature != "" && manifest.Signature != signature {
			return errors.New("release.json and release.json.sig signatures differ")
		}
		manifest.Signature = signature
	case errors.Is(err, os.ErrNotExist):
		if *requireSignature {
			return errors.New("release.json.sig is required")
		}
	default:
		return fmt.Errorf("read signature: %w", err)
	}

	if manifest.Signature == "" {
		if *requireSignature {
			return errors.New("manifest is unsigned")
		}
		fmt.Fprintln(os.Stderr, "nginx-guard-release: manifest is unsigned; skipping signature verification")
	} else {
		key, err := resolvePublicKey(*publicKey, *keyFile)
		if err != nil {
			return err
		}
		if err := update.VerifyManifest(manifest, key); err != nil {
			return err
		}
	}

	if err := update.VerifyBundle(manifest, *directory, *maxBytes); err != nil {
		return err
	}
	limits := update.BundleLimits{MaxBundleBytes: *maxBytes, MaxFileBytes: *maxBytes}
	if err := update.ValidateBundleDirectory(*directory, limits); err != nil {
		return err
	}
	return nil
}

func collectArtifacts(directory, manifestPath, signaturePath string) ([]update.Artifact, error) {
	root, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	skip := make(map[string]struct{}, 2)
	for _, path := range []string{manifestPath, signaturePath} {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		skip[absolute] = struct{}{}
	}
	var artifacts []update.Artifact
	err = filepath.WalkDir(root, func(current string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if _, ok := skip[current]; ok {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("bundle entry %q is not a regular file", current)
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		digest, size, err := hashFile(current)
		if err != nil {
			return err
		}
		artifacts = append(artifacts, update.Artifact{Name: filepath.ToSlash(relative), SHA256: digest, Size: size})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	return artifacts, nil
}

func hashFile(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hasher := sha256.New()
	size, err := io.Copy(hasher, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), size, nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(contents)))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, errors.New("private key must be a base64 Ed25519 private key")
	}
	return ed25519.PrivateKey(decoded), nil
}

func resolvePublicKey(encoded, keyFile string) (ed25519.PublicKey, error) {
	if encoded != "" {
		return update.ParsePublicKey(encoded)
	}
	if keyFile != "" {
		privateKey, err := readPrivateKey(keyFile)
		if err != nil {
			return nil, err
		}
		return privateKey.Public().(ed25519.PublicKey), nil
	}
	return nil, errors.New("a public key or signing key file is required to verify the signature")
}

func writeManifest(path string, manifest update.Manifest) error {
	contents, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	contents = append(contents, '\n')
	if err := os.WriteFile(path, contents, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return nil
}
