package proxmox

import (
	"context"
	"os"
	"testing"
	"time"

	"labdeck/internal/config"
)

func TestIntegrationProxmoxReadOnly(t *testing.T) {
	if os.Getenv("LABDECK_INTEGRATION_TEST") != "1" {
		t.Skip("set LABDECK_INTEGRATION_TEST=1 to run live Proxmox integration tests")
	}

	cfg, err := config.Load("", false, nil)
	if err != nil {
		t.Fatalf("config.Load() error: %v", err)
	}
	cfg.Proxmox.ReadOnly = true

	client, err := NewClient(cfg.Proxmox)
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ver, err := client.Version(ctx)
	if err != nil {
		t.Fatalf("Version() error: %v", err)
	}
	if ver.Version == "" {
		t.Fatal("Version() returned empty version")
	}

	resources, err := client.ClusterResources(ctx)
	if err != nil {
		t.Fatalf("ClusterResources() error: %v", err)
	}
	if len(resources) == 0 {
		t.Fatal("ClusterResources() returned 0 resources")
	}
}
