package routerlifecycle

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMultiInitAdaptersNeverAssumeSystemd(t *testing.T) {
	var ran [][]string
	runner := func(ctx context.Context, bin string, args []string) (string, error) {
		ran = append(ran, append([]string{bin}, args...))
		return "ok", nil
	}
	for _, kind := range []string{"procd", "systemd", "init.d", "busybox", "vendor"} {
		ad, err := NewServiceAdapter(kind, "aegis-v4", runner)
		if err != nil {
			t.Fatalf("NewServiceAdapter(%s): %v", kind, err)
		}
		unit := ad.RenderServiceDefinition("/opt/aegis-v4/current", "/etc/aegis-v4/config.json")
		if strings.TrimSpace(unit) == "" {
			t.Fatalf("%s returned empty service definition", kind)
		}
		if err := ad.Start(context.Background()); err != nil {
			t.Fatalf("%s Start: %v", kind, err)
		}
		if err := ad.Stop(context.Background()); err != nil {
			t.Fatalf("%s Stop: %v", kind, err)
		}
	}
	// Verify procd used /etc/init.d/aegis-v4, not systemctl.
	if len(ran) == 0 || ran[0][0] == "systemctl" {
		t.Fatalf("procd must not assume systemctl, got %v", ran)
	}
}

func TestHealthDistinguishesProcessAliveFromHealthy(t *testing.T) {
	budget := ResourceBudget{MaxRAMBytes: 32 << 20, MaxStorageBytes: 16 << 20}
	procOnly := HealthReport{
		DeviceID:              "r1",
		ProcessAlive:          true,
		AgentOperational:      false,
		BackendConnected:      false,
		NetworkingOperational: false,
		MemoryUsedBytes:       12 << 20,
		StorageUsedBytes:      4 << 20,
		ReportedAt:            time.Now().UTC(),
	}
	res := EvaluateHealth(procOnly, budget)
	if res.Healthy || res.SummaryState == "HEALTHY" {
		t.Fatalf("running process alone must NOT be healthy, got %+v", res)
	}

	overBudget := HealthReport{
		DeviceID:              "r1",
		ProcessAlive:          true,
		AgentOperational:      true,
		BackendConnected:      true,
		NetworkingOperational: true,
		MemoryUsedBytes:       64 << 20,
		StorageUsedBytes:      4 << 20,
	}
	if res2 := EvaluateHealth(overBudget, budget); res2.Healthy || res2.WithinResourceBudget {
		t.Fatalf("expected over-budget rejection, got %+v", res2)
	}

	good := overBudget
	good.MemoryUsedBytes = 16 << 20
	if res3 := EvaluateHealth(good, budget); !res3.Healthy || res3.SummaryState != "HEALTHY" {
		t.Fatalf("expected healthy assessment, got %+v", res3)
	}
}

func TestScopedBackupAndTargetedRollbackPreservesUnrelatedFiles(t *testing.T) {
	root := t.TempDir()
	// Pre-existing unrelated router config (must never be touched or overwritten).
	unrelated := filepath.Join(root, "etc", "config", "network")
	if err := os.MkdirAll(filepath.Dir(unrelated), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("config interface 'wan'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing file that our install modifies.
	modFile := filepath.Join(root, "etc", "firewall.user")
	if err := os.WriteFile(modFile, []byte("# original firewall\n"), 0644); err != nil {
		t.Fatal(err)
	}
	createdFile := filepath.Join(root, "etc", "init.d", "aegis-v4")
	if err := os.MkdirAll(filepath.Dir(createdFile), 0755); err != nil {
		t.Fatal(err)
	}

	backupDir := filepath.Join(t.TempDir(), "backup")
	doc := RecoveryDocumentation{
		SupportedMechanism:       "uboot-tftp-and-scoped-rollback",
		RequiredAccess:           "local-wired-lan-ssh-or-serial",
		BackupLocation:           backupDir,
		Prerequisites:            "verified local admin session",
		RollbackSteps:            []string{"stop aegis-v4", "restore modified files", "remove created files"},
		FactoryResetImplications: "restores factory default Wi-Fi and LAN passwords",
		VendorRecoveryTools:      "OpenWrt TFTP recovery",
		KnownLimitations:         []string{"requires physical access if LAN lock-out occurs"},
	}

	// Refuse backup if recovery documentation is incomplete.
	if _, err := CreateScopedBackup(root, backupDir, []string{createdFile}, []string{modFile}, RecoveryDocumentation{}); err == nil {
		t.Fatal("expected missing recovery documentation to block backup/install")
	}

	bm, err := CreateScopedBackup(root, backupDir, []string{createdFile}, []string{modFile}, doc)
	if err != nil {
		t.Fatalf("CreateScopedBackup: %v", err)
	}

	// Simulate installation modifications and an owner edit to unrelated network config AFTER backup.
	if err := os.WriteFile(modFile, []byte("# modified by aegis\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(createdFile, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("config interface 'wan'\noption proto 'pppoe'\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := RollbackScoped(root, bm); err != nil {
		t.Fatalf("RollbackScoped: %v", err)
	}
	gotMod, _ := os.ReadFile(modFile)
	if string(gotMod) != "# original firewall\n" {
		t.Fatalf("modified file not restored: %q", gotMod)
	}
	if _, err := os.Stat(createdFile); !os.IsNotExist(err) {
		t.Fatalf("created file was not removed during rollback")
	}
	gotUnrelated, _ := os.ReadFile(unrelated)
	if !strings.Contains(string(gotUnrelated), "pppoe") {
		t.Fatalf("rollback clobbered subsequent unrelated owner change: %q", gotUnrelated)
	}
}

func TestPreserveRouterFunctionalityDetectsFirewallFlushAndWANDrift(t *testing.T) {
	before := NetworkBaseline{
		WANInterface:       "eth0.2",
		WANIP:              "203.0.113.10",
		DefaultGateway:     "203.0.113.1",
		LANInterfaces:      []string{"br-lan"},
		DHCPActive:         true,
		DNSServers:         []string{"1.1.1.1"},
		NATActive:          true,
		FirewallRuleCount:  42,
		WiFiSSIDs:          []string{"HomeWiFi"},
		RoutingTableDigest: "abc123",
	}
	flushed := before
	flushed.FirewallRuleCount = 0
	if err := VerifyPreserved(before, flushed, AuthorizedDelta{}); err == nil {
		t.Fatal("expected firewall flush to fail preservation check")
	}

	dnsChanged := before
	dnsChanged.DNSServers = []string{"9.9.9.9"}
	if err := VerifyPreserved(before, dnsChanged, AuthorizedDelta{}); err == nil {
		t.Fatal("expected unauthorized DNS change to fail preservation check")
	}

	valid := before
	if err := VerifyPreserved(before, valid, AuthorizedDelta{}); err != nil {
		t.Fatalf("expected identical baseline to pass: %v", err)
	}
}
