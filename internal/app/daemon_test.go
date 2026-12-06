package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nginx-guard/nginx-guard/internal/config"
)

func TestNewRejectsUnsupportedModeAndFirewallEnablement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		configuration config.Config
		want          string
	}{
		{
			name: "manual mode",
			configuration: config.Config{
				Runtime: config.RuntimeConfig{Mode: config.ModeManual},
			},
			want: "supports observe mode only",
		},
		{
			name: "nftables enabled",
			configuration: config.Config{
				Runtime:  config.RuntimeConfig{Mode: config.ModeObserve, Database: filepath.Join(t.TempDir(), "guard.db")},
				NFTables: config.NFTablesConfig{Enabled: true},
			},
			want: "no firewall adapter",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(context.Background(), test.configuration)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("New() error = %v, want %q", err, test.want)
			}
		})
	}
}
