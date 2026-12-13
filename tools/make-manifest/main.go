// Command make-manifest generates and signs the nginx-guard release manifest.
//
// It is a standalone tool that uses only the standard library. It walks a
// release directory, records the SHA-256 and size of every regular file, builds
// the canonical manifest, signs it with an Ed25519 private key, and writes
// release.json (with the embedded signature) and release.json.sig (detached).
//
// The canonical bytes match internal/update: artifacts are sorted by name, the
// signature field is omitted, HTML escaping is disabled, and no trailing newline
// is included. The signature is base64 (standard) over those bytes.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	manifestSchemaVersion = 1
	manifestName          = "release.json"
	signatureName         = "release.json.sig"
)

type artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type manifest struct {
	SchemaVersion    int        `json:"schema_version"`
	Version          string     `json:"version"`
	Commit           string     `json:"commit"`
	BuildDate        string     `json:"build_date"`
	Channel          string     `json:"channel"`
	MinSchemaVersion int        `json:"min_schema_version"`
	MaxSchemaVersion int        `json:"max_schema_version"`
	Arch             string     `json:"arch"`
	Artifacts        []artifact `json:"artifacts"`
	Signature        string     `json:"signature"`
}

type canonicalManifest struct {
	SchemaVersion    int        `json:"schema_version"`
	Version          string     `json:"version"`
	Commit           string     `json:"commit"`
	BuildDate        string     `json:"build_date"`
	Channel          string     `json:"channel"`
	MinSchemaVersion int        `json:"min_schema_version"`
	MaxSchemaVersion int        `json:"max_schema_version"`
	Arch             string     `json:"arch"`
	Artifacts        []artifact `json:"artifacts"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "make-manifest:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("make-manifest", flag.ContinueOnError)
	directory := flags.String("dir", "", "release directory to hash (required)")
	version := flags.String("version", "", "release version, e.g. v0.1.2 (required)")
	commit := flags.String("commit", "unknown", "source commit")
	buildDate := flags.String("build-date", "unknown", "build timestamp")
	channel := flags.String("channel", "stable", "stable or prerelease")
	arch := flags.String("arch", "linux/amd64", "target architecture")
	minSchema := flags.Int("min-schema", 1, "minimum compatible schema version")
	maxSchema := flags.Int("max-schema", 5, "maximum compatible schema version")
	keyFile := flags.String("key-file", os.Getenv("NGINX_GUARD_SIGNING_KEY_FILE"), "base64 Ed25519 private key file")
	output := flags.String("output", "", "manifest output path (default DIR/release.json)")
	signatureOutput := flags.String("signature-output", "", "detached signature output path (default DIR/release.json.sig)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *directory == "" || *version == "" {
		return errors.New("--dir and --version are required")
	}
	if *output == "" {
		*output = filepath.Join(*directory, manifestName)
	}
	if *signatureOutput == "" {
		*signatureOutput = filepath.Join(*directory, signatureName)
	}

	artifacts, err := collectArtifacts(*directory, *output, *signatureOutput)
	if err != nil {
		return err
	}
	value := manifest{
		SchemaVersion:    manifestSchemaVersion,
		Version:          *version,
		Commit:           *commit,
		BuildDate:        *buildDate,
		Channel:          *channel,
		MinSchemaVersion: *minSchema,
		MaxSchemaVersion: *maxSchema,
		Arch:             *arch,
		Artifacts:        artifacts,
	}

	if *keyFile != "" {
		privateKey, err := readPrivateKey(*keyFile)
		if err != nil {
			return err
		}
		payload, err := value.canonicalBytes()
		if err != nil {
			return err
		}
		value.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, payload))
		if err := os.WriteFile(*signatureOutput, []byte(value.Signature+"\n"), 0o644); err != nil {
			return fmt.Errorf("write signature: %w", err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "warning: no signing key; writing an unsigned manifest")
	}

	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*output, encoded, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	fmt.Printf("wrote %s (%d artifacts)\n", *output, len(artifacts))
	return nil
}

// canonicalBytes returns the deterministic bytes that are signed. Artifacts are
// sorted by name and the signature field is omitted.
func (value manifest) canonicalBytes() ([]byte, error) {
	artifacts := make([]artifact, len(value.Artifacts))
	copy(artifacts, value.Artifacts)
	sort.Slice(artifacts, func(left, right int) bool {
		return artifacts[left].Name < artifacts[right].Name
	})
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(canonicalManifest{
		SchemaVersion:    value.SchemaVersion,
		Version:          value.Version,
		Commit:           value.Commit,
		BuildDate:        value.BuildDate,
		Channel:          value.Channel,
		MinSchemaVersion: value.MinSchemaVersion,
		MaxSchemaVersion: value.MaxSchemaVersion,
		Arch:             value.Arch,
		Artifacts:        artifacts,
	}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// collectArtifacts walks the release directory and records every regular file
// except the manifest and signature outputs.
func collectArtifacts(directory, manifestPath, signaturePath string) ([]artifact, error) {
	root := filepath.Clean(directory)
	manifestPath = filepath.Clean(manifestPath)
	signaturePath = filepath.Clean(signaturePath)
	artifacts := make([]artifact, 0)
	err := filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if current == manifestPath || current == signaturePath {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", current)
		}
		relative, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		digest, err := fileSHA256(current)
		if err != nil {
			return err
		}
		artifacts = append(artifacts, artifact{Name: filepath.ToSlash(relative), SHA256: digest, Size: info.Size()})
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

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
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
