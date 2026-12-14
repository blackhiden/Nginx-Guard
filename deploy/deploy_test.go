package deploy

import (
	"os"
	"strings"
	"testing"
)

func TestServiceArtifactsKeepPrivilegeInTheDaemonOnly(t *testing.T) {
	daemon, err := os.ReadFile("systemd/nginx-guardd.service")
	if err != nil {
		t.Fatal(err)
	}
	web, err := os.ReadFile("systemd/nginx-guard-web.service")
	if err != nil {
		t.Fatal(err)
	}
	daemonText := string(daemon)
	webText := string(web)
	for _, expected := range []string{"User=nginx-guard\n", "Group=nginx-guard\n", "AmbientCapabilities=CAP_NET_ADMIN", "CapabilityBoundingSet=CAP_NET_ADMIN", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "After=local-fs.target network-online.target nginx.service"} {
		if !strings.Contains(daemonText, expected) {
			t.Errorf("daemon unit missing %q", expected)
		}
	}
	for _, forbidden := range []string{"CAP_NET_ADMIN", "AmbientCapabilities=", "CapabilityBoundingSet=CAP_NET_ADMIN"} {
		if strings.Contains(webText, forbidden) {
			t.Errorf("WebUI unit contains privileged capability setting %q", forbidden)
		}
	}
	for _, expected := range []string{"User=nginx-guard-web\n", "Group=nginx-guard-web\n", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes", "Requires=nginx-guardd.service", "--listen 0.0.0.0:8080"} {
		if !strings.Contains(webText, expected) {
			t.Errorf("WebUI unit missing %q", expected)
		}
	}
}

func TestTmpfilesAndNginxExampleDeclareSafePaths(t *testing.T) {
	tmpfiles, err := os.ReadFile("systemd/nginx-guard.tmpfiles")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"/run/nginx-guard 0750 nginx-guard nginx-guard", "/var/lib/nginx-guard 0750 nginx-guard nginx-guard", "/etc/nginx-guard 0750 root nginx-guard"} {
		if !strings.Contains(string(tmpfiles), expected) {
			t.Errorf("tmpfiles configuration missing %q", expected)
		}
	}
	nginx, err := os.ReadFile("nginx/access-log.example.conf")
	if err != nil {
		t.Fatal(err)
	}
	nginxText := string(nginx)
	for _, expected := range []string{"log_format nginx_guard escape=json", `"uri":"$uri"`, "flush=1s", "query strings are omitted"} {
		if !strings.Contains(nginxText, expected) {
			t.Errorf("Nginx example missing %q", expected)
		}
	}
	if strings.Contains(nginxText, `"uri":"$request_uri"`) {
		t.Fatal("Nginx example records request_uri and may retain query strings")
	}
}

func TestDebianInstallerKeepsControlPeersSeparateAndActivatesBothServices(t *testing.T) {
	installer, err := os.ReadFile("debian/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	installerText := string(installer)
	for _, expected := range []string{
		"DAEMON_USER=nginx-guard",
		"CLI_USER=nginx-guard-cli",
		"WEB_USER=nginx-guard-web",
		"usermod --append --groups \"$SERVICE_GROUP\" \"$CLI_USER\"",
		"usermod --append --groups \"$SERVICE_GROUP\" \"$WEB_USER\"",
		"usermod --append --groups \"$LOG_GROUP\" \"$DAEMON_USER\"",
		"control_uids: [$CLI_UID]",
		"web_uids: [$WEB_UID]",
		"WebUI listener: 0.0.0.0:8080 (all IPv4 interfaces)",
		"plaintext HTTP",
		"Restrict port 8080 to trusted networks",
		"topology: observe_only",
		"/^nftables:$/,/^[^ ]/s|^  enabled: .*|  enabled: false|",
		"systemctl enable nginx-guardd.service nginx-guard-web.service",
		"systemctl restart nginx-guardd.service",
		"systemctl restart nginx-guard-web.service",
	} {
		if !strings.Contains(installerText, expected) {
			t.Errorf("Debian installer missing %q", expected)
		}
	}
	for _, forbidden := range []string{"nft flush", "flush ruleset", "CAP_NET_ADMIN"} {
		if strings.Contains(installerText, forbidden) {
			t.Errorf("Debian installer must not contain firewall operation %q", forbidden)
		}
	}
}

func TestReleaseBundleIncludesDebianInstaller(t *testing.T) {
	buildScript, err := os.ReadFile("release/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buildScript), "install -m 0755 deploy/debian/install.sh dist/install-debian.sh") {
		t.Fatal("release build does not package the Debian installer")
	}
	verifyScript, err := os.ReadFile("release/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(verifyScript), `test -x "$artifact/install-debian.sh"`) {
		t.Fatal("release verification does not require the executable Debian installer")
	}
}

func TestGitHubReleaseWorkflowScopesWritePermissionToPublishJob(t *testing.T) {
	workflow, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflowText := string(workflow)
	for _, expected := range []string{
		"tags:\n      - 'v*'",
		"contents: read",
		"make verify",
		"go test -race ./...",
		"deploy/release/verify.sh dist",
		"sha256sum",
		"gh release create",
		"--verify-tag",
	} {
		if !strings.Contains(workflowText, expected) {
			t.Errorf("release workflow missing %q", expected)
		}
	}
	buildStart := strings.Index(workflowText, "\n  build:\n")
	publishStart := strings.Index(workflowText, "\n  publish:\n")
	if buildStart < 0 || publishStart <= buildStart {
		t.Fatal("release workflow must define build before publish jobs")
	}
	buildJob := workflowText[buildStart:publishStart]
	publishJob := workflowText[publishStart:]
	if strings.Contains(buildJob, "contents: write") {
		t.Fatal("build job must not have repository write permission")
	}
	for _, expected := range []string{"needs: build", "contents: write"} {
		if !strings.Contains(publishJob, expected) {
			t.Errorf("publish job missing %q", expected)
		}
	}
}

func TestReleasePipelineGeneratesAndVerifiesSignedManifest(t *testing.T) {
	buildScript, err := os.ReadFile("release/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"go run ./tools/make-manifest",
		"--key-file \"$NGINX_GUARD_SIGNING_KEY_FILE\"",
		"--min-schema \"$min_schema\"",
		"--max-schema \"$max_schema\"",
	} {
		if !strings.Contains(string(buildScript), expected) {
			t.Errorf("release build script missing %q", expected)
		}
	}

	verifyScript, err := os.ReadFile("release/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"go run ./cmd/nginx-guard-release verify",
		"--require-signature",
		"NGINX_GUARD_PUBLIC_KEY",
	} {
		if !strings.Contains(string(verifyScript), expected) {
			t.Errorf("release verify script missing %q", expected)
		}
	}

	workflow, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"secrets.NGINX_GUARD_SIGNING_KEY",
		"NGINX_GUARD_SIGNING_KEY_FILE",
		"release.json",
		"release.json.sig",
		"Verify release bundle rejects tampering",
		"Verify release bundle rejects a bad signature",
		"Commit release manifest to main",
		"Publish release manifest to gh-pages",
	} {
		if !strings.Contains(string(workflow), expected) {
			t.Errorf("release workflow missing %q", expected)
		}
	}
}

func TestUpdateHelperUnitsAreNarrowAndRootOwned(t *testing.T) {
	service, err := os.ReadFile("update/nginx-guard-update.service")
	if err != nil {
		t.Fatal(err)
	}
	serviceText := string(service)
	for _, expected := range []string{
		"Type=oneshot",
		"User=root",
		"Group=root",
		"ProtectSystem=strict",
		"ExecStart=/usr/libexec/nginx-guard/nginx-guard-update --staging-dir /var/lib/nginx-guard/updates --marker /var/lib/nginx-guard/updates/authorization.json",
		"ReadWritePaths=/usr/libexec/nginx-guard /usr/share/nginx-guard/web /var/lib/nginx-guard/updates /var/backups/nginx-guard /etc/systemd/system",
		"ReadOnlyPaths=/etc/nginx-guard",
		"NoNewPrivileges=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"ConditionPathExists=/var/lib/nginx-guard/updates/authorization.json",
		"ConditionPathExists=/etc/nginx-guard/update-public-key",
	} {
		if !strings.Contains(serviceText, expected) {
			t.Errorf("update service unit missing %q", expected)
		}
	}
	for _, forbidden := range []string{"ExecStart=/bin/sh", "ExecStart=/bin/bash", "sh -c", "bash -c", "CAP_NET_ADMIN", "AmbientCapabilities="} {
		if strings.Contains(serviceText, forbidden) {
			t.Errorf("update service unit contains forbidden %q", forbidden)
		}
	}

	path, err := os.ReadFile("update/nginx-guard-update.path")
	if err != nil {
		t.Fatal(err)
	}
	pathText := string(path)
	for _, expected := range []string{
		"PathExists=/var/lib/nginx-guard/updates/authorization.json",
		"Unit=nginx-guard-update.service",
	} {
		if !strings.Contains(pathText, expected) {
			t.Errorf("update path unit missing %q", expected)
		}
	}
}

func TestUpdateHelperHasNoShellPath(t *testing.T) {
	source, err := os.ReadFile("../cmd/nginx-guard-update/main.go")
	if err != nil {
		t.Fatal(err)
	}
	sourceText := string(source)
	for _, forbidden := range []string{"os/exec", "exec.Command", "sh -c", "bash -c", "system(", "popen"} {
		if strings.Contains(sourceText, forbidden) {
			t.Errorf("update helper contains forbidden shell path %q", forbidden)
		}
	}
	for _, forbidden := range []string{"internal/firewall", "internal/store", "modernc.org/sqlite"} {
		if strings.Contains(sourceText, forbidden) {
			t.Errorf("update helper imports forbidden package %q", forbidden)
		}
	}
	for _, expected := range []string{"--staging-dir", "--marker", "update.DefaultPublicKeyPath"} {
		if !strings.Contains(sourceText, expected) {
			t.Errorf("update helper missing %q", expected)
		}
	}
}

func TestTmpfilesCreatesUpdateStagingDirectory(t *testing.T) {
	tmpfiles, err := os.ReadFile("systemd/nginx-guard.tmpfiles")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tmpfiles), "/var/lib/nginx-guard/updates 0750 nginx-guard nginx-guard") {
		t.Fatal("tmpfiles configuration does not create the update staging directory")
	}
}
