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
	for _, expected := range []string{"User=nginx-guard-web\n", "Group=nginx-guard-web\n", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes", "Requires=nginx-guardd.service"} {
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
