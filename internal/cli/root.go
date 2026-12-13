// Package cli implements the nginx-guard Unix-socket API client commands.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nginx-guard/nginx-guard/internal/app"
	"github.com/nginx-guard/nginx-guard/internal/build"
	"github.com/nginx-guard/nginx-guard/internal/config"
	"github.com/nginx-guard/nginx-guard/internal/control"
	"github.com/nginx-guard/nginx-guard/internal/event"
	"github.com/nginx-guard/nginx-guard/internal/firewall"
	"github.com/nginx-guard/nginx-guard/internal/policy"
	nginxsource "github.com/nginx-guard/nginx-guard/internal/source/nginx"
)

const (
	defaultConfigPath = "/etc/nginx-guard/config.yaml"
	defaultSocketPath = "/run/nginx-guard/daemon.sock"
)

// Run executes a CLI command and returns an error suitable for stderr.
func Run(ctx context.Context, arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 {
		printUsage(stderr)
		return errors.New("a command is required")
	}

	switch arguments[0] {
	case "version":
		return printVersion(arguments[1:], stdout)
	case "status":
		return printStatus(ctx, arguments[1:], stdout)
	case "doctor":
		return printDoctor(ctx, arguments[1:], stdout)
	case "config":
		return runConfig(arguments[1:], stdout)
	case "sources":
		return printSources(ctx, arguments[1:], stdout)
	case "events":
		return runEvents(ctx, arguments[1:], stdout)
	case "policy":
		return runPolicy(ctx, arguments[1:], stdout)
	case "audit":
		return runAudit(ctx, arguments[1:], stdout)
	case "decisions":
		return runDecisions(ctx, arguments[1:], stdout)
	case "firewall":
		return runFirewall(ctx, arguments[1:], stdout)
	case "automatic":
		return runAutomatic(ctx, arguments[1:], stdout)
	case "block":
		return runBlocks(ctx, arguments[1:], stdout)
	case "allow":
		return runAllows(ctx, arguments[1:], stdout)
	case "user":
		return runUsers(ctx, arguments[1:], stdout)
	case "update":
		return runUpdate(ctx, arguments[1:], stdout)
	case "help", "--help", "-h":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", arguments[0])
	}
}

func runFirewall(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard firewall status|plan|reconcile [--socket PATH] [--output text|json]")
	}
	switch arguments[0] {
	case "status":
		return printFirewallStatus(ctx, arguments[1:], stdout)
	case "plan":
		return printFirewallPlan(ctx, arguments[1:], stdout)
	case "reconcile":
		return reconcileFirewall(ctx, arguments[1:], stdout)
	case "authorize":
		return authorizeFirewallPlan(ctx, arguments[1:], stdout)
	case "provision":
		return provisionFirewallFoundation(ctx, arguments[1:], stdout)
	case "emergency-disable":
		return emergencyDisableFirewall(ctx, arguments[1:], stdout)
	default:
		return errors.New("usage: nginx-guard firewall status|plan|reconcile [--socket PATH] [--output text|json]")
	}
}

func runAutomatic(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 || arguments[0] != "rollback" {
		return errors.New("usage: nginx-guard automatic rollback --yes [--socket PATH] [--output text|json]")
	}
	flags := flag.NewFlagSet("automatic rollback", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	yes := flags.Bool("yes", false, "confirm rollback of all active automatic blocks")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if !*yes {
		return errors.New("usage: nginx-guard automatic rollback --yes [--socket PATH] [--output text|json]")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.RollbackAutomatic(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "revoked automatic blocks: %d\n", len(response.Blocks))
	})
}

func reconcileFirewall(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall reconcile", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.ReconcileNow(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		value := response.Reconciliation
		fmt.Fprintf(writer, "state=%s detail=%s desired=%d observed=%d missing=%d unknown=%d\n", value.State, value.Detail, value.DesiredElements, value.ObservedElements, value.MissingElements, value.UnknownElements)
	})
}

func emergencyDisableFirewall(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall emergency-disable", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	yes := flags.Bool("yes", false, "confirm removal of the verified owned nginx_guard foundation")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if !*yes {
		return errors.New("usage: nginx-guard firewall emergency-disable --yes [--socket PATH] [--output text|json]")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	if err := client.EmergencyDisableFirewall(ctx); err != nil {
		return err
	}
	return writeOutput(stdout, *output, map[string]string{"state": "disabled"}, func(writer io.Writer) {
		fmt.Fprintln(writer, "disabled verified nginx-guard firewall foundation")
	})
}

func provisionFirewallFoundation(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall provision", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	fingerprint := flags.String("fingerprint", "", "fingerprint returned by firewall plan")
	yes := flags.Bool("yes", false, "confirm creation of the reviewed absent foundation")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *fingerprint == "" || !*yes {
		return errors.New("usage: nginx-guard firewall provision --fingerprint FINGERPRINT --yes [--socket PATH] [--output text|json]")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	if err := client.ProvisionFirewallFoundation(ctx, control.FirewallProvisionRequest{PlanFingerprint: *fingerprint}); err != nil {
		return err
	}
	return writeOutput(stdout, *output, map[string]string{"state": "provisioned", "plan_fingerprint": *fingerprint}, func(writer io.Writer) {
		fmt.Fprintf(writer, "provisioned absent firewall foundation for plan: %s\n", *fingerprint)
	})
}

func authorizeFirewallPlan(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall authorize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.AuthorizeFirewallPlan(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "authorized firewall plan: %s\n", response.PlanFingerprint)
	})
}

func runBlocks(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard block add|remove|list")
	}
	switch arguments[0] {
	case "add":
		flags := flag.NewFlagSet("block add", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
		duration := flags.Duration("duration", 0, "temporary block duration")
		reason := flags.String("reason", "", "operator reason")
		output := flags.String("output", "text", "text or json")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 || *duration <= 0 || *reason == "" {
			return errors.New("usage: nginx-guard block add IP_OR_HOST_CIDR --duration DURATION --reason TEXT [--socket PATH] [--output text|json]")
		}
		client, err := control.NewClient(*socketPath)
		if err != nil {
			return err
		}
		response, err := client.AddBlock(ctx, control.BlockAddRequest{Target: flags.Arg(0), DurationMS: duration.Milliseconds(), Reason: *reason})
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printBlocksText(writer, []app.Block{response.Block}) })
	case "remove":
		flags := flag.NewFlagSet("block remove", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
		reason := flags.String("reason", "", "operator reason")
		output := flags.String("output", "text", "text or json")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 || *reason == "" {
			return errors.New("usage: nginx-guard block remove IP_OR_HOST_CIDR --reason TEXT [--socket PATH] [--output text|json]")
		}
		client, err := control.NewClient(*socketPath)
		if err != nil {
			return err
		}
		response, err := client.RemoveBlock(ctx, control.BlockRemoveRequest{Target: flags.Arg(0), Reason: *reason})
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printBlocksText(writer, []app.Block{response.Block}) })
	case "list":
		flags := flag.NewFlagSet("block list", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
		limit := flags.Int("limit", 100, "maximum blocks")
		output := flags.String("output", "text", "text or json")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if *limit < 1 || *limit > 500 {
			return errors.New("block list --limit must be between 1 and 500")
		}
		client, err := control.NewClient(*socketPath)
		if err != nil {
			return err
		}
		response, err := client.Blocks(ctx, app.BlockFilter{Limit: *limit})
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printBlocksText(writer, response.Blocks) })
	default:
		return errors.New("usage: nginx-guard block add|remove|list")
	}
}

func runAllows(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard allow add|remove|list")
	}
	switch arguments[0] {
	case "add", "remove":
		flags := flag.NewFlagSet("allow "+arguments[0], flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
		reason := flags.String("reason", "", "operator reason")
		output := flags.String("output", "text", "text or json")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 || *reason == "" {
			return errors.New("usage: nginx-guard allow add|remove IP_OR_CIDR --reason TEXT [--socket PATH] [--output text|json]")
		}
		client, err := control.NewClient(*socketPath)
		if err != nil {
			return err
		}
		request := control.AllowRequest{Target: flags.Arg(0), Reason: *reason}
		if arguments[0] == "remove" {
			if err := client.RemoveAllow(ctx, request); err != nil {
				return err
			}
			return writeOutput(stdout, *output, map[string]string{"target": flags.Arg(0), "state": "removed"}, func(writer io.Writer) { fmt.Fprintf(writer, "removed allow entry %s\n", flags.Arg(0)) })
		}
		response, err := client.AddAllow(ctx, request)
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printAllowsText(writer, []app.AllowEntry{response.Allow}) })
	case "list":
		flags := flag.NewFlagSet("allow list", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
		output := flags.String("output", "text", "text or json")
		if err := flags.Parse(arguments[1:]); err != nil {
			return err
		}
		client, err := control.NewClient(*socketPath)
		if err != nil {
			return err
		}
		response, err := client.Allows(ctx)
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printAllowsText(writer, response.Allows) })
	default:
		return errors.New("usage: nginx-guard allow add|remove|list")
	}
}

func runUsers(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard user bootstrap|create|list|disable|password-reset")
	}
	flags := flag.NewFlagSet("user "+arguments[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	username := flags.String("username", "", "username")
	role := flags.String("role", "", "admin, operator, or viewer")
	passwordStdin := flags.Bool("password-stdin", false, "read password from standard input")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	switch arguments[0] {
	case "bootstrap", "create":
		if *username == "" || !*passwordStdin {
			return errors.New("user bootstrap/create requires --username USER --password-stdin")
		}
		password, err := readPasswordStdin()
		if err != nil {
			return err
		}
		var response control.UserResponse
		if arguments[0] == "bootstrap" {
			response, err = client.BootstrapAdmin(ctx, control.UserBootstrapRequest{Username: *username, Password: password})
		} else {
			if *role == "" {
				return errors.New("user create requires --role admin|operator|viewer")
			}
			response, err = client.CreateUser(ctx, control.UserCreateRequest{Username: *username, Password: password, Role: *role})
		}
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printUsersText(writer, []app.User{response.User}) })
	case "list":
		response, err := client.Users(ctx)
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) { printUsersText(writer, response.Users) })
	case "disable":
		if flags.NArg() != 1 {
			return errors.New("usage: nginx-guard user disable USER [--socket PATH]")
		}
		return client.DisableUser(ctx, flags.Arg(0))
	case "password-reset":
		if flags.NArg() != 1 || !*passwordStdin {
			return errors.New("usage: nginx-guard user password-reset USER --password-stdin [--socket PATH]")
		}
		password, err := readPasswordStdin()
		if err != nil {
			return err
		}
		return client.ResetUserPassword(ctx, flags.Arg(0), control.PasswordResetRequest{Password: password})
	default:
		return errors.New("usage: nginx-guard user bootstrap|create|list|disable|password-reset")
	}
}

func readPasswordStdin() (string, error) {
	contents, err := io.ReadAll(io.LimitReader(os.Stdin, 257))
	if err != nil {
		return "", fmt.Errorf("read password from standard input: %w", err)
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(contents), "\n"), "\r")
	if password == "" || len(password) > 256 {
		return "", errors.New("password input is invalid")
	}
	return password, nil
}

func runUpdate(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard update status|check|download|apply|rollback [--socket PATH] [--output text|json]")
	}
	switch arguments[0] {
	case "status":
		return printUpdateStatus(ctx, arguments[1:], stdout)
	case "check":
		return checkUpdate(ctx, arguments[1:], stdout)
	case "download":
		return downloadUpdate(ctx, arguments[1:], stdout)
	case "apply":
		return applyUpdate(ctx, arguments[1:], stdout)
	case "rollback":
		return rollbackUpdate(ctx, arguments[1:], stdout)
	default:
		return errors.New("usage: nginx-guard update status|check|download|apply|rollback [--socket PATH] [--output text|json]")
	}
}

func printUpdateStatus(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("update status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.UpdateStatus(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printUpdateStatusText(writer, response.Update)
	})
}

func checkUpdate(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("update check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.CheckUpdate(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printUpdateAvailabilityText(writer, response.Availability)
	})
}

// downloadUpdate reads the release bundle from standard input and forwards it to
// the daemon for verification and staging. It never applies an update.
func downloadUpdate(ctx context.Context, arguments []string, stdout io.Writer) error {
	return downloadUpdateFrom(ctx, arguments, stdout, os.Stdin)
}

func downloadUpdateFrom(ctx context.Context, arguments []string, stdout io.Writer, bundle io.Reader) error {
	flags := flag.NewFlagSet("update download", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.DownloadUpdate(ctx, bundle)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printUpdateDownloadText(writer, response.Download)
	})
}

// applyUpdate requests an explicit administrator-confirmed apply of the staged
// bundle. It requires --yes and never executes the apply itself; the daemon
// writes the authorization marker and the privileged helper performs the swap.
func applyUpdate(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("update apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	yes := flags.Bool("yes", false, "confirm applying the staged version")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if !*yes {
		return errors.New("usage: nginx-guard update apply --yes [--socket PATH] [--output text|json]")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.ApplyUpdate(ctx, control.UpdateApplyRequest{Confirm: true})
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printUpdateApplyText(writer, response.Apply)
	})
}

func printUpdateApplyText(writer io.Writer, apply app.UpdateApplyResult) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "CONFIRMED\t%t\n", true)
	fmt.Fprintf(output, "STATE\t%s\n", apply.State)
	fmt.Fprintf(output, "STAGED VERSION\t%s\n", apply.Version)
	fmt.Fprintf(output, "MANIFEST HASH\t%s\n", apply.ManifestHash)
	fmt.Fprintf(output, "ISSUED\t%s\n", apply.IssuedAt.Format(time.RFC3339))
	output.Flush()
}

// rollbackUpdate requests an explicit administrator-confirmed rollback to the
// previous version. It requires --yes and never executes the rollback itself.
func rollbackUpdate(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("update rollback", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	yes := flags.Bool("yes", false, "confirm rollback to the previous version")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if !*yes {
		return errors.New("usage: nginx-guard update rollback --yes [--socket PATH] [--output text|json]")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.RollbackUpdate(ctx, control.UpdateRollbackRequest{Confirm: true})
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printUpdateRollbackText(writer, response.Rollback)
	})
}

func printUpdateRollbackText(writer io.Writer, rollback app.UpdateRollbackResult) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "STATE\t%s\n", rollback.State)
	fmt.Fprintf(output, "VERSION\t%s\n", rollback.Version)
	fmt.Fprintf(output, "MANIFEST HASH\t%s\n", rollback.ManifestHash)
	fmt.Fprintf(output, "ISSUED\t%s\n", rollback.IssuedAt.Format(time.RFC3339))
	output.Flush()
}

func printUpdateStatusText(writer io.Writer, status app.UpdateStatus) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "ENABLED\t%t\n", status.Enabled)
	fmt.Fprintf(output, "STATE\t%s\n", status.State)
	fmt.Fprintf(output, "CURRENT VERSION\t%s\n", status.CurrentVersion)
	fmt.Fprintf(output, "STAGED VERSION\t%s\n", status.StagedVersion)
	fmt.Fprintf(output, "CHANNEL\t%s\n", status.Channel)
	if status.LastCheckAt != nil {
		fmt.Fprintf(output, "LAST CHECK\t%s\n", status.LastCheckAt.Format(time.RFC3339))
	}
	fmt.Fprintf(output, "LAST ERROR\t%s\n", status.LastError)
	fmt.Fprintf(output, "UPDATED\t%s\n", status.UpdatedAt.Format(time.RFC3339))
	output.Flush()
}

func printUpdateAvailabilityText(writer io.Writer, availability app.UpdateAvailability) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "STATUS\t%s\n", availability.Status)
	fmt.Fprintf(output, "REASON\t%s\n", availability.Reason)
	fmt.Fprintf(output, "CURRENT VERSION\t%s\n", availability.CurrentVersion)
	fmt.Fprintf(output, "MANIFEST VERSION\t%s\n", availability.ManifestVersion)
	fmt.Fprintf(output, "CHANNEL\t%s\n", availability.Channel)
	fmt.Fprintf(output, "PINNED VERSION\t%s\n", availability.PinnedVersion)
	fmt.Fprintf(output, "CHECKED\t%s\n", availability.CheckedAt.Format(time.RFC3339))
	fmt.Fprintf(output, "DETAIL\t%s\n", availability.Detail)
	output.Flush()
}

func printUpdateDownloadText(writer io.Writer, download app.UpdateDownloadResult) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "STATE\t%s\n", download.State)
	fmt.Fprintf(output, "VERSION\t%s\n", download.Version)
	fmt.Fprintf(output, "MANIFEST HASH\t%s\n", download.ManifestHash)
	fmt.Fprintf(output, "STAGED\t%s\n", download.StagedAt.Format(time.RFC3339))
	output.Flush()
}

func printFirewallStatus(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.FirewallStatus(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printFirewallStatusText(writer, response.Firewall)
	})
}

func printFirewallPlan(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("firewall plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.FirewallPlan(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "DRY RUN\t%t\nMUTATION ALLOWED\t%t\nPLAN FINGERPRINT\t%s\nTABLE\t%s %s\nINTEGRATION\t%s\nCHAIN\t%s\n", response.Result.Plan.DryRun, response.Result.Plan.MutationAllowed, response.PlanFingerprint, response.Result.Plan.Table.Family, response.Result.Plan.Table.Name, response.Result.Plan.Integration.Mode, response.Result.Plan.Integration.Chain)
		if response.Result.Plan.Integration.Priority != nil {
			fmt.Fprintf(writer, "HOOK\t%s\nPRIORITY\t%d\n", response.Result.Plan.Integration.Hook, *response.Result.Plan.Integration.Priority)
		}
		for _, set := range response.Result.Plan.Sets {
			fmt.Fprintf(writer, "SET\t%s family=%s timeout=%dms maximum_elements=%d\n", set.Name, set.AddressFamily, set.DefaultTimeoutMS, set.MaximumElements)
		}
		for _, rule := range response.Result.Plan.Rules {
			fmt.Fprintf(writer, "RULE\tsource_family=%s set=%s action=%s\n", rule.AddressFamily, rule.SetName, rule.Action)
		}
		fmt.Fprintln(writer, "PREFLIGHT")
		printFirewallStatusText(writer, response.Result.Preflight)
	})
}

func runPolicy(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard policy status|mode|automatic-plan|test|calibrate")
	}
	switch arguments[0] {
	case "status":
		return printPolicyStatus(ctx, arguments[1:], stdout)
	case "mode":
		return runPolicyMode(ctx, arguments[1:], stdout)
	case "automatic-plan":
		return printAutomaticPlan(ctx, arguments[1:], stdout)
	case "test":
		return testPolicy(ctx, arguments[1:], stdout)
	case "calibrate":
		return calibratePolicy(ctx, arguments[1:], stdout)
	default:
		return errors.New("usage: nginx-guard policy status|mode|automatic-plan|test|calibrate")
	}
}

func printAutomaticPlan(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("policy automatic-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	limit := flags.Int("limit", 50, "maximum recommendations to simulate")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *limit < 1 || *limit > 100 {
		return errors.New("policy automatic-plan --limit must be between 1 and 100")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.AutomaticPlan(ctx, *limit)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "mode=%s firewall_ready=%t plan_authorized=%t reconciliation=%s\n", response.Plan.Mode, response.Plan.FirewallReady, response.Plan.PlanAuthorized, response.Plan.Reconciliation.State)
		for _, candidate := range response.Plan.Candidates {
			fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", candidate.DecisionID, candidate.Target, candidate.SourceID, candidate.Eligibility, candidate.ReasonCode, candidate.Detail)
		}
	})
}

func runPolicyMode(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard policy mode show|preview|set observe|manual|enforce")
	}
	flags := flag.NewFlagSet("policy mode "+arguments[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	switch arguments[0] {
	case "show":
		response, err := client.Status(ctx)
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) {
			fmt.Fprintf(writer, "mode=%s\n%s\n", response.Status.Mode, response.Status.Enforcement.Reason)
		})
	case "preview":
		if flags.NArg() != 1 || !validMode(flags.Arg(0)) {
			return errors.New("usage: nginx-guard policy mode preview observe|manual|enforce [--socket PATH] [--output text|json]")
		}
		response, err := client.ModePreview(ctx, flags.Arg(0))
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) {
			preview := response.Preview
			fmt.Fprintf(writer, "current=%s requested=%s safe=%t reason=%s\n", preview.CurrentMode, preview.RequestedMode, preview.Safe, preview.Reason)
		})
	case "set":
		if flags.NArg() != 1 || !validMode(flags.Arg(0)) {
			return errors.New("usage: nginx-guard policy mode set observe|manual|enforce [--socket PATH] [--output text|json]")
		}
		response, err := client.SetMode(ctx, control.ModeChangeRequest{Mode: flags.Arg(0)})
		if err != nil {
			return err
		}
		return writeOutput(stdout, *output, response, func(writer io.Writer) {
			fmt.Fprintf(writer, "mode=%s safe=%t\n", response.Preview.RequestedMode, response.Preview.Safe)
		})
	default:
		return errors.New("usage: nginx-guard policy mode show|preview|set observe|manual|enforce")
	}
}

func validMode(value string) bool {
	return value == config.ModeObserve || value == config.ModeManual || value == config.ModeEnforce
}

func runAudit(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 || arguments[0] != "list" {
		return errors.New("usage: nginx-guard audit list [--socket PATH] [--limit N] [--operation OPERATION] [--output text|json]")
	}
	flags := flag.NewFlagSet("audit list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	limit := flags.Int("limit", 100, "maximum audit records")
	operation := flags.String("operation", "", "operation filter")
	targetType := flags.String("target-type", "", "target type filter")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("audit list --limit must be between 1 and 500")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Audit(ctx, app.AuditFilter{Operation: *operation, TargetType: *targetType, Limit: *limit})
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		if len(response.Records) == 0 {
			fmt.Fprintln(writer, "no audit records")
			return
		}
		for _, record := range response.Records {
			fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", record.OccurredAt.Format(time.RFC3339), record.Operation, record.TargetType, record.TargetID, record.Actor, record.Reason)
		}
	})
}

func printPolicyStatus(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("policy status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Policy(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		status := response.Policy
		fmt.Fprintf(writer, "POLICY\t%s v%d\nMODE\t%s\nSCOPE\t%s\nWINDOW\t%dms\nVHOST OVERRIDES\t%d\nTRACKED KEYS\t%d\nEVICTED KEYS\t%d\nDROPPED WINDOW EVENTS\t%d\nDECISION CAPACITY\t%d\n", status.ID, status.Version, status.Mode, status.DefaultScope, status.WindowMS, status.VHostOverrides, status.TrackedKeys, status.EvictedKeysTotal, status.DroppedEvents, status.DecisionCapacity)
	})
}

func testPolicy(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("policy test", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	policyPath := flags.String("policy", "", "policy YAML file")
	policyFile := flags.String("file", "", "policy YAML file")
	inputPath := flags.String("input", "", "JSONL event input file")
	sourceID := flags.String("source", "replay", "source ID to attach to replayed events")
	defaultVHost := flags.String("default-vhost", "", "default vhost when record has none")
	maxRecordBytes := flags.Int("max-record-bytes", 64<<10, "maximum JSONL record size")
	limit := flags.Int("limit", 100, "maximum decision results, between 1 and 500")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *policyPath == "" {
		*policyPath = *policyFile
	}
	if *policyPath == "" || *inputPath == "" {
		return errors.New("policy test --policy (or --file) and --input are required")
	}
	if *maxRecordBytes < 1024 || *maxRecordBytes > 1<<20 {
		return errors.New("policy test --max-record-bytes must be between 1024 and 1048576")
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("policy test --limit must be between 1 and 500")
	}
	document, err := policy.LoadFile(*policyPath)
	if err != nil {
		return err
	}
	evaluator, err := policy.NewEvaluator(document)
	if err != nil {
		return err
	}
	input, err := os.Open(*inputPath)
	if err != nil {
		return fmt.Errorf("open policy test input: %w", err)
	}
	defer input.Close()
	parser, err := nginxsource.NewParser(*sourceID, *defaultVHost)
	if err != nil {
		return err
	}
	result, err := policy.Replay(ctx, input, parser, *maxRecordBytes, *limit, evaluator)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, result, func(writer io.Writer) {
		fmt.Fprintf(writer, "records=%d accepted=%d invalid=%d oversized=%d decisions=%d\n", result.Parse.ReadRecords, result.Parse.AcceptedEvents, sumCounters(result.Parse.InvalidByCode), result.Parse.OversizedRecords, len(result.Decisions))
		printReplayDecisionsText(writer, result.Decisions)
	})
}

type calibrationOutput struct {
	InputSHA256             string                   `json:"input_sha256"`
	TrafficClassification   string                   `json:"traffic_classification"`
	Parse                   nginxsource.ReplayResult `json:"parse"`
	DecisionsTotal          uint64                   `json:"decisions_total"`
	Actions                 map[string]uint64        `json:"actions"`
	Reasons                 map[string]uint64        `json:"reasons"`
	Recommendations         uint64                   `json:"recommendations"`
	RecommendationRate      float64                  `json:"recommendation_rate"`
	FalsePositiveCandidates *uint64                  `json:"false_positive_candidates,omitempty"`
}

func calibratePolicy(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("policy calibrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	policyPath := flags.String("policy", "", "policy YAML file")
	inputPath := flags.String("input", "", "JSONL event input file")
	sourceID := flags.String("source", "calibration", "source ID to attach to replayed events")
	defaultVHost := flags.String("default-vhost", "", "default vhost when record has none")
	maxRecordBytes := flags.Int("max-record-bytes", 64<<10, "maximum JSONL record size")
	trafficClassification := flags.String("traffic-classification", "unknown", "benign, mixed, or unknown")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *policyPath == "" || *inputPath == "" {
		return errors.New("policy calibrate --policy and --input are required")
	}
	if *maxRecordBytes < 1024 || *maxRecordBytes > 1<<20 {
		return errors.New("policy calibrate --max-record-bytes must be between 1024 and 1048576")
	}
	if !oneOf(*trafficClassification, "benign", "mixed", "unknown") {
		return errors.New("policy calibrate --traffic-classification must be benign, mixed, or unknown")
	}
	document, err := policy.LoadFile(*policyPath)
	if err != nil {
		return err
	}
	evaluator, err := policy.NewEvaluator(document)
	if err != nil {
		return err
	}
	input, err := os.Open(*inputPath)
	if err != nil {
		return fmt.Errorf("open policy calibration input: %w", err)
	}
	defer input.Close()
	digest := sha256.New()
	parser, err := nginxsource.NewParser(*sourceID, *defaultVHost)
	if err != nil {
		return err
	}
	result, err := policy.Calibrate(ctx, io.TeeReader(input, digest), parser, *maxRecordBytes, evaluator)
	if err != nil {
		return err
	}
	response := calibrationOutput{
		InputSHA256:           fmt.Sprintf("%x", digest.Sum(nil)),
		TrafficClassification: *trafficClassification,
		Parse:                 result.Parse,
		DecisionsTotal:        result.DecisionsTotal,
		Actions:               result.Actions,
		Reasons:               result.Reasons,
		Recommendations:       result.Recommendations(),
		RecommendationRate:    result.RecommendationRate(),
	}
	if *trafficClassification == "benign" {
		candidates := response.Recommendations
		response.FalsePositiveCandidates = &candidates
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "input_sha256=%s classification=%s records=%d accepted=%d invalid=%d oversized=%d decisions=%d recommendations=%d recommendation_rate=%.6f\n", response.InputSHA256, response.TrafficClassification, response.Parse.ReadRecords, response.Parse.AcceptedEvents, sumCounters(response.Parse.InvalidByCode), response.Parse.OversizedRecords, response.DecisionsTotal, response.Recommendations, response.RecommendationRate)
		if response.FalsePositiveCandidates != nil {
			fmt.Fprintf(writer, "false_positive_candidates=%d\n", *response.FalsePositiveCandidates)
		} else {
			fmt.Fprintln(writer, "false_positive_candidates=not_applicable; classify input as benign only after independent review")
		}
	})
}

func runDecisions(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 || arguments[0] != "list" {
		return errors.New("usage: nginx-guard decisions list [--socket PATH] [--source ID] [--client-ip IP] [--vhost HOST] [--action ACTION] [--limit N] [--output text|json]")
	}
	flags := flag.NewFlagSet("decisions list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	sourceID := flags.String("source", "", "source ID")
	clientIP := flags.String("client-ip", "", "normalized client IP")
	vhost := flags.String("vhost", "", "vhost")
	action := flags.String("action", "", "allow, observe, or recommend_block")
	limit := flags.Int("limit", 100, "maximum decisions, between 1 and 500")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("decisions list --limit must be between 1 and 500")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Decisions(ctx, app.DecisionFilter{SourceID: *sourceID, ClientIP: *clientIP, VHost: *vhost, Action: *action, Limit: *limit})
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printDecisionSummariesText(writer, response.Decisions)
	})
}

func printVersion(arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("version", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	return writeOutput(stdout, *output, map[string]string{"version": build.Version}, func(writer io.Writer) {
		fmt.Fprintln(writer, build.Version)
	})
}

func printStatus(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Status(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printStatusText(writer, response.Status)
	})
}

func printDoctor(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("file", defaultConfigPath, "configuration file")
	socketPath := flags.String("socket", "", "daemon Unix socket; defaults to configuration runtime.socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}

	configuration, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("configuration check: %w", err)
	}
	localChecks := localDoctorChecks(configuration)
	selectedSocket := *socketPath
	if selectedSocket == "" {
		selectedSocket = configuration.Runtime.Socket
	}
	client, err := control.NewClient(selectedSocket)
	if err != nil {
		return err
	}
	response, daemonErr := client.Diagnostics(ctx)
	if daemonErr != nil {
		response.Diagnostics = app.Diagnostics{Overall: "degraded", Checks: append(localChecks, app.Check{
			Name:   "daemon",
			State:  "not_reachable",
			Detail: "daemon diagnostics are unavailable; local configuration checks completed",
		})}
	} else {
		response.Diagnostics.Checks = append(localChecks, response.Diagnostics.Checks...)
	}

	if daemonErr == nil && !hasDegradedCheck(response.Diagnostics.Checks) {
		response.Diagnostics.Overall = "ready"
	}
	if daemonErr != nil {
		response.Diagnostics.Overall = "degraded"
	}

	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printDiagnosticsText(writer, response.Diagnostics)
	})
}

func runConfig(arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 || arguments[0] != "validate" {
		return errors.New("usage: nginx-guard config validate [--file PATH] [--output text|json]")
	}
	flags := flag.NewFlagSet("config validate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("file", defaultConfigPath, "configuration file")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	configuration, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	response := map[string]any{
		"valid":   true,
		"version": configuration.Version,
		"mode":    configuration.Runtime.Mode,
		"sources": len(configuration.Sources),
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "configuration valid: version=%d mode=%s sources=%d\n", configuration.Version, configuration.Runtime.Mode, len(configuration.Sources))
	})
}

func printSources(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 || (arguments[0] != "list" && arguments[0] != "status") {
		return errors.New("usage: nginx-guard sources list|status [--socket PATH] [--output text|json]")
	}
	flags := flag.NewFlagSet("sources "+arguments[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Sources(ctx)
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printSourcesText(writer, response.Sources)
	})
}

func runEvents(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) == 0 {
		return errors.New("usage: nginx-guard events tail|replay")
	}
	switch arguments[0] {
	case "tail":
		return printEvents(ctx, arguments[1:], stdout)
	case "replay":
		return replayEvents(ctx, arguments[1:], stdout)
	default:
		return errors.New("usage: nginx-guard events tail|replay")
	}
}

func printEvents(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("events tail", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socketPath := flags.String("socket", defaultSocketPath, "daemon Unix socket")
	sourceID := flags.String("source", "", "source ID")
	limit := flags.Int("limit", 100, "maximum events, between 1 and 500")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("events tail --limit must be between 1 and 500")
	}
	client, err := control.NewClient(*socketPath)
	if err != nil {
		return err
	}
	response, err := client.Events(ctx, app.EventFilter{SourceID: *sourceID, Limit: *limit})
	if err != nil {
		return err
	}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		printEventsText(writer, response.Events)
	})
}

func replayEvents(ctx context.Context, arguments []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("events replay", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	inputPath := flags.String("file", "", "JSONL input file")
	sourceID := flags.String("source", "replay", "source ID to attach to replayed events")
	defaultVHost := flags.String("default-vhost", "", "default vhost when the record has none")
	maxRecordBytes := flags.Int("max-record-bytes", 64<<10, "maximum JSONL record size")
	limit := flags.Int("limit", 100, "maximum canonical event summaries, between 1 and 500")
	output := flags.String("output", "text", "text or json")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if *inputPath == "" {
		return errors.New("events replay --file is required")
	}
	if *maxRecordBytes < 1024 || *maxRecordBytes > 1<<20 {
		return errors.New("events replay --max-record-bytes must be between 1024 and 1048576")
	}
	if *limit < 1 || *limit > 500 {
		return errors.New("events replay --limit must be between 1 and 500")
	}
	input, err := os.Open(*inputPath)
	if err != nil {
		return fmt.Errorf("open replay input: %w", err)
	}
	defer input.Close()
	parser, err := nginxsource.NewParser(*sourceID, *defaultVHost)
	if err != nil {
		return err
	}
	var events []app.EventSummary
	result, err := nginxsource.Replay(ctx, input, parser, *maxRecordBytes, func(value event.Event) error {
		if len(events) >= *limit {
			return nil
		}
		peerIP := ""
		if value.PeerIP.IsValid() {
			peerIP = value.PeerIP.String()
		}
		events = append(events, app.EventSummary{
			OccurredAt:     value.OccurredAt,
			ReceivedAt:     value.ReceivedAt,
			SourceID:       value.SourceID,
			ClientIP:       value.ClientIP.String(),
			PeerIP:         peerIP,
			VHost:          value.VHost,
			Method:         value.Method,
			URIPath:        value.URIPath,
			Status:         value.Status,
			IngestionLagMS: value.IngestionLag.Milliseconds(),
		})
		return nil
	})
	if err != nil {
		return err
	}
	response := struct {
		Result nginxsource.ReplayResult `json:"result"`
		Events []app.EventSummary       `json:"events"`
	}{Result: result, Events: events}
	return writeOutput(stdout, *output, response, func(writer io.Writer) {
		fmt.Fprintf(writer, "records=%d accepted=%d invalid=%d oversized=%d\n", result.ReadRecords, result.AcceptedEvents, sumCounters(result.InvalidByCode), result.OversizedRecords)
		printEventsText(writer, events)
	})
}

func localDoctorChecks(configuration config.Config) []app.Check {
	checks := []app.Check{{
		Name:   "configuration",
		State:  "pass",
		Detail: "configuration is valid and defaults to observe mode",
	}}
	for _, source := range configuration.Sources {
		if !source.Enabled {
			checks = append(checks, app.Check{Name: "source:" + source.ID, State: "skipped", Detail: "source is disabled"})
			continue
		}
		info, err := os.Stat(source.Path)
		if err != nil {
			checks = append(checks, app.Check{Name: "source:" + source.ID, State: "not_readable", Detail: "configured source path is not currently readable"})
			continue
		}
		if !info.Mode().IsRegular() {
			checks = append(checks, app.Check{Name: "source:" + source.ID, State: "invalid", Detail: "configured source path is not a regular file"})
			continue
		}
		file, err := os.Open(source.Path)
		if err != nil {
			checks = append(checks, app.Check{Name: "source:" + source.ID, State: "not_readable", Detail: "configured source file cannot be opened"})
			continue
		}
		if err := file.Close(); err != nil {
			checks = append(checks, app.Check{Name: "source:" + source.ID, State: "not_readable", Detail: "configured source file cannot be closed after read check"})
			continue
		}
		checks = append(checks, app.Check{Name: "source:" + source.ID, State: "pass", Detail: "configured source file is readable"})
	}
	return checks
}

func hasDegradedCheck(checks []app.Check) bool {
	for _, check := range checks {
		if check.State == "fail" || check.State == "invalid" || check.State == "not_readable" || check.State == "warn" {
			return true
		}
	}
	return false
}

func writeOutput(writer io.Writer, format string, value any, printText func(io.Writer)) error {
	switch format {
	case "text":
		printText(writer)
		return nil
	case "json":
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(value)
	default:
		return fmt.Errorf("unsupported output format %q; use text or json", format)
	}
}

func printStatusText(writer io.Writer, status app.Status) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "STATE\t%s\n", status.Health.State)
	fmt.Fprintf(output, "VERSION\t%s\n", status.Version)
	fmt.Fprintf(output, "MODE\t%s\n", status.Mode)
	fmt.Fprintf(output, "STARTED\t%s\n", status.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(output, "DATABASE\t%s\n", status.Health.Database)
	fmt.Fprintf(output, "INGESTION\t%s\n", status.Health.Ingestion)
	fmt.Fprintf(output, "QUEUE\tdepth=%d capacity=%d dropped=%d\n", status.Queue.Depth, status.Queue.Capacity, status.Queue.Dropped)
	fmt.Fprintf(output, "FIREWALL\t%s\n", status.Health.Firewall)
	fmt.Fprintf(output, "ENFORCEMENT\t%s (%s)\n", status.Enforcement.State, status.Enforcement.Reason)
	output.Flush()
}

func printDiagnosticsText(writer io.Writer, diagnostics app.Diagnostics) {
	fmt.Fprintf(writer, "overall: %s\n", diagnostics.Overall)
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "CHECK\tSTATE\tDETAIL")
	for _, check := range diagnostics.Checks {
		fmt.Fprintf(output, "%s\t%s\t%s\n", check.Name, check.State, check.Detail)
	}
	output.Flush()
}

func printFirewallStatusText(writer io.Writer, status firewall.Status) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintf(output, "STATE\t%s\n", status.State)
	fmt.Fprintf(output, "READ ONLY\t%t\n", status.ReadOnly)
	fmt.Fprintf(output, "MUTATION ALLOWED\t%t\n", status.MutationAllowed)
	fmt.Fprintf(output, "NETLINK\t%s\n", status.Features.Netlink)
	fmt.Fprintf(output, "INET FAMILY\t%s\n", status.Features.INetFamily)
	fmt.Fprintf(output, "TIMEOUT SETS\t%s\n", status.Features.TimeoutSets)
	fmt.Fprintf(output, "TABLE\t%s\n", status.Table.Detail)
	fmt.Fprintf(output, "OWNERSHIP\t%s\n", status.Table.Ownership)
	for _, chain := range status.Table.Chains {
		priority := ""
		if chain.Priority != nil {
			priority = fmt.Sprintf("%d", *chain.Priority)
		}
		fmt.Fprintf(output, "CHAIN\t%s base=%t hook=%s priority=%s type=%s\n", chain.Name, chain.Base, chain.Hook, priority, chain.Type)
		for _, rule := range chain.Rules {
			fmt.Fprintf(output, "RULE\tsource_family=%s set=%s action=%s\n", rule.AddressFamily, rule.SetName, rule.Action)
		}
	}
	for _, set := range status.Table.Sets {
		fmt.Fprintf(output, "SET\t%s family=%s timeout=%t default_timeout=%dms elements=%d\n", set.Name, set.AddressFamily, set.HasTimeout, set.DefaultTimeoutMS, set.ElementCount)
	}
	for _, conflict := range status.Conflicts {
		fmt.Fprintf(output, "CONFLICT\t%s severity=%s detail=%s\n", conflict.Code, conflict.Severity, conflict.Detail)
	}
	output.Flush()
}

func printSourcesText(writer io.Writer, sources []app.SourceStatus) {
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "ID\tSTATE\tEVENTS\tINVALID\tDROPPED\tREAD ERRORS\tROTATIONS\tDEFAULT VHOST")
	for _, source := range sources {
		fmt.Fprintf(output, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n", source.ID, source.State, source.EventsTotal, source.InvalidTotal, source.DroppedTotal, source.ReadErrorsTotal, source.RotationsTotal, source.DefaultVHost)
	}
	output.Flush()
}

func printEventsText(writer io.Writer, events []app.EventSummary) {
	if len(events) == 0 {
		fmt.Fprintln(writer, "no recent canonical events")
		return
	}
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "OCCURRED\tSOURCE\tCLIENT\tPEER\tVHOST\tMETHOD\tSTATUS\tPATH\tLAG")
	for _, event := range events {
		fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%dms\n", event.OccurredAt.Format(time.RFC3339), event.SourceID, event.ClientIP, event.PeerIP, event.VHost, event.Method, event.Status, event.URIPath, event.IngestionLagMS)
	}
	output.Flush()
}

func printDecisionSummariesText(writer io.Writer, decisions []app.DecisionSummary) {
	if len(decisions) == 0 {
		fmt.Fprintln(writer, "no recent policy decisions")
		return
	}
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "OCCURRED\tSOURCE\tCLIENT\tVHOST\tACTION\tSCORE\tREASON\tSIGNALS\tTHREAT INTEL")
	for _, decision := range decisions {
		codes := make([]string, 0, len(decision.Signals))
		for _, signal := range decision.Signals {
			codes = append(codes, signal.Code)
		}
		threatSources := make([]string, 0, len(decision.ThreatMatches))
		for _, match := range decision.ThreatMatches {
			threatSources = append(threatSources, match.Source+":"+match.Indicator+"@"+match.ExpiresAt.Format(time.RFC3339))
		}
		fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", decision.OccurredAt.Format(time.RFC3339), decision.SourceID, decision.ClientIP, decision.VHost, decision.Action, decision.Score, decision.ReasonCode, strings.Join(codes, ","), strings.Join(threatSources, ","))
	}
	output.Flush()
}

func printBlocksText(writer io.Writer, blocks []app.Block) {
	if len(blocks) == 0 {
		fmt.Fprintln(writer, "no manual blocks")
		return
	}
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "ID\tTARGET\tSTATE\tEXPIRES\tREASON\tSYNC ERROR")
	for _, block := range blocks {
		expiresAt := ""
		if block.ExpiresAt != nil {
			expiresAt = block.ExpiresAt.Format(time.RFC3339)
		}
		fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%s\n", block.ID, block.Target, block.State, expiresAt, block.Reason, block.SyncError)
	}
	output.Flush()
}

func printAllowsText(writer io.Writer, entries []app.AllowEntry) {
	if len(entries) == 0 {
		fmt.Fprintln(writer, "no allow entries")
		return
	}
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "ID\tTARGET\tCREATED BY\tCREATED\tREASON")
	for _, entry := range entries {
		fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\n", entry.ID, entry.Target, entry.CreatedBy, entry.CreatedAt.Format(time.RFC3339), entry.Reason)
	}
	output.Flush()
}

func printUsersText(writer io.Writer, users []app.User) {
	if len(users) == 0 {
		fmt.Fprintln(writer, "no local users")
		return
	}
	output := tabwriter.NewWriter(writer, 0, 4, 2, ' ', 0)
	fmt.Fprintln(output, "ID\tUSERNAME\tROLE\tENABLED\tLAST LOGIN")
	for _, user := range users {
		lastLogin := ""
		if user.LastLoginAt != nil {
			lastLogin = user.LastLoginAt.Format(time.RFC3339)
		}
		fmt.Fprintf(output, "%s\t%s\t%s\t%t\t%s\n", user.ID, user.Username, user.Role, user.Enabled, lastLogin)
	}
	output.Flush()
}

func printReplayDecisionsText(writer io.Writer, decisions []policy.Decision) {
	summaries := make([]app.DecisionSummary, 0, len(decisions))
	for _, decision := range decisions {
		summaries = append(summaries, app.DecisionSummary{
			OccurredAt: decision.OccurredAt,
			SourceID:   decision.SourceID,
			ClientIP:   decision.ClientIP,
			VHost:      decision.VHost,
			Action:     decision.Action,
			Score:      decision.Score,
			ReasonCode: decision.ReasonCode,
			Signals:    decisionSignals(decision),
		})
	}
	printDecisionSummariesText(writer, summaries)
}

func decisionSignals(decision policy.Decision) []app.SignalSummary {
	signals := make([]app.SignalSummary, 0, len(decision.Signals))
	for _, signal := range decision.Signals {
		signals = append(signals, app.SignalSummary{Code: signal.Code, Description: signal.Description, Observed: signal.Observed, Threshold: signal.Threshold, WindowMS: signal.WindowMS, Weight: signal.Weight})
	}
	return signals
}

func sumCounters(counters map[string]uint64) uint64 {
	var total uint64
	for _, count := range counters {
		total += count
	}
	return total
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

func printUsage(writer io.Writer) {
	fmt.Fprint(writer, strings.TrimSpace(`Usage:
  nginx-guard version [--output text|json]
  nginx-guard firewall status|plan|reconcile [--socket PATH] [--output text|json]
  nginx-guard doctor [--file PATH] [--socket PATH] [--output text|json]
  nginx-guard config validate [--file PATH] [--output text|json]
  nginx-guard sources list [--socket PATH] [--output text|json]
  nginx-guard sources status [--socket PATH] [--output text|json]

  nginx-guard events tail [--socket PATH] [--source ID] [--limit N] [--output text|json]
  nginx-guard events replay --file EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
  nginx-guard policy status [--socket PATH] [--output text|json]
  nginx-guard policy mode show|preview|set observe|manual|enforce [--socket PATH] [--output text|json]
  nginx-guard policy automatic-plan [--socket PATH] [--limit N] [--output text|json]
  nginx-guard policy test --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
  nginx-guard policy test --file POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--limit N] [--output text|json]
  nginx-guard policy calibrate --policy POLICY.yaml --input EVENTS.jsonl [--source ID] [--default-vhost HOST] [--max-record-bytes N] [--traffic-classification benign|mixed|unknown] [--output text|json]
  nginx-guard decisions list [--socket PATH] [--source ID] [--client-ip IP] [--vhost HOST] [--action ACTION] [--limit N] [--output text|json]
  nginx-guard audit list [--socket PATH] [--limit N] [--operation OPERATION] [--output text|json]
  nginx-guard firewall status [--socket PATH] [--output text|json]
  nginx-guard firewall plan [--socket PATH] [--output text|json]
  nginx-guard firewall authorize [--socket PATH] [--output text|json]
  nginx-guard firewall provision --fingerprint FINGERPRINT --yes [--socket PATH] [--output text|json]
  nginx-guard firewall emergency-disable --yes [--socket PATH] [--output text|json]
  nginx-guard automatic rollback --yes [--socket PATH] [--output text|json]
  nginx-guard block add IP_OR_HOST_CIDR --duration DURATION --reason TEXT [--socket PATH] [--output text|json]
  nginx-guard block remove IP_OR_HOST_CIDR --reason TEXT [--socket PATH] [--output text|json]
  nginx-guard block list [--socket PATH] [--limit N] [--output text|json]
  nginx-guard allow add IP_OR_CIDR --reason TEXT [--socket PATH] [--output text|json]
  nginx-guard allow remove IP_OR_CIDR --reason TEXT [--socket PATH] [--output text|json]
  nginx-guard allow list [--socket PATH] [--output text|json]
  nginx-guard user bootstrap --username USER --password-stdin [--socket PATH] [--output text|json]
  nginx-guard user create --username USER --role admin|operator|viewer --password-stdin [--socket PATH] [--output text|json]
  nginx-guard user list [--socket PATH] [--output text|json]
  nginx-guard user disable USER [--socket PATH]
  nginx-guard user password-reset USER --password-stdin [--socket PATH]
  nginx-guard update status [--socket PATH] [--output text|json]
  nginx-guard update check [--socket PATH] [--output text|json]
  nginx-guard update download [--socket PATH] [--output text|json]  (reads the release bundle from standard input)
  nginx-guard update apply --yes [--socket PATH] [--output text|json]
  nginx-guard update rollback --yes [--socket PATH] [--output text|json]
`)+"\n")
}

// SocketPathForConfig returns the configured socket path for callers needing it.
func SocketPathForConfig(path string) (string, error) {
	configuration, err := config.Load(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(configuration.Runtime.Socket), nil
}
