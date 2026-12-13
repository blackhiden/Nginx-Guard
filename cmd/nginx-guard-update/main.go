// Command nginx-guard-update is the root-owned apply/rollback helper.
//
// It accepts only a staging directory and an authorization marker path. It
// re-verifies the marker, the manifest signature, and every artifact checksum
// before the apply or rollback procedure runs. It never accepts arbitrary
// commands or paths and never invokes a shell.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nginx-guard/nginx-guard/internal/update"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, update.DefaultPublicKeyPath); err != nil {
		fmt.Fprintln(os.Stderr, "nginx-guard-update:", err)
		os.Exit(1)
	}
}

// run parses the fixed arguments, loads the pinned release public key, and
// executes the verified update request. It is separated from main so tests can
// exercise the argument and refusal behavior without a real root helper.
func run(args []string, stdout, stderr io.Writer, publicKeyPath string) error {
	flags := flag.NewFlagSet("nginx-guard-update", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stagingDir := flags.String("staging-dir", "", "absolute staging directory")
	markerPath := flags.String("marker", "", "absolute authorization marker path")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *stagingDir == "" || *markerPath == "" {
		return errors.New("--staging-dir and --marker are required")
	}
	if !filepath.IsAbs(*stagingDir) || !filepath.IsAbs(*markerPath) {
		return errors.New("--staging-dir and --marker must be absolute paths")
	}
	publicKey, err := readPublicKey(publicKeyPath)
	if err != nil {
		return err
	}
	applier, err := update.NewApplier(update.ApplyOptions{
		BinDir:       update.DefaultBinDir,
		AssetDir:     update.DefaultAssetDir,
		UnitDir:      update.DefaultUnitDir,
		DatabasePath: update.DefaultDatabasePath,
		BackupDir:    update.DefaultBackupDir,
		ResultPath:   filepath.Join(*stagingDir, update.ResultFileName),
		Services:     update.ExecServiceManager{},
		Readiness:    update.HTTPReadiness{URL: update.DefaultReadinessURL},
	})
	if err != nil {
		return err
	}
	executor, err := update.NewExecutor(update.ExecutorOptions{
		StagingDir: *stagingDir,
		MarkerPath: *markerPath,
		PublicKey:  publicKey,
		Applier:    applier,
	})
	if err != nil {
		return err
	}
	verified, err := executor.Execute(context.Background())
	if errors.Is(err, update.ErrApplyNotImplemented) || errors.Is(err, update.ErrRollbackNotImplemented) {
		fmt.Fprintf(stderr, "nginx-guard-update: verified %s at %s; %v\n", verified.Version, verified.Path, err)
		return err
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "completed update operation for %s\n", verified.Version)
	return nil
}

// readPublicKey reads the pinned base64 Ed25519 release public key.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read release public key: %w", err)
	}
	return update.ParsePublicKey(string(contents))
}
