package installplan

import (
	"aegis-core/v4/compat"
	"aegis-core/v4/discovery"
	"testing"
	"time"
)

func testIdentity(conf discovery.Confidence, ramBytes, storageBytes uint64) discovery.AggregatedIdentity {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mk := func(v string) discovery.ObservedField {
		return discovery.ObservedField{Value: v, Method: "ssh-preflight", EvidenceSource: "test", Confidence: conf, Timestamp: now, Verified: conf == discovery.ConfidenceVerified}
	}
	return discovery.AggregatedIdentity{
		TargetAddress:          "192.168.8.1",
		OverallConfidence:      conf,
		AvailableRAMBytes:      ramBytes,
		AvailableStorageBytes:  storageBytes,
		NetworkingCapabilities: []string{"tun", "nftables", "fw4", "ipv4-forward"},
		Fields: discovery.FieldSet{
			Manufacturer:        mk("GL.iNet"),
			ProductModel:        mk("GL-MT3000"),
			HardwareRevision:    mk("v1.0"),
			BoardID:             mk("glinet,gl-mt3000"),
			CPUArchitecture:     mk("aarch64_cortex-a53"),
			ABI:                 mk("musl"),
			FirmwareName:        mk("OpenWrt"),
			FirmwareVersion:     mk("23.05.4"),
			KernelVersion:       mk("5.15.162"),
			PackageManager:      mk("opkg"),
			InitSystem:          mk("procd"),
			ExecutionPrivileges: mk("uid=0(root)"),
			Region:              mk("GLOBAL"),
			ISPCustomization:    mk("none"),
			AvailableRAM:        mk("268435456"),
			AvailableStorage:    mk("67108864"),
		},
	}
}

func testRegistry(approval string, includeHW bool) compat.Registry {
	evs := []compat.Evidence{
		{Level: compat.Discoverable, Kind: "manufacturer-documentation", Source: "spec", Date: "2026-12-01", Notes: "spec"},
		{Level: compat.Installable, Kind: "install-test", Source: "lab", Date: "2026-12-10", Notes: "lab"},
		{Level: compat.Runnable, Kind: "runtime-test", Source: "lab", Date: "2026-12-11", Notes: "run"},
		{Level: compat.NetworkingCapable, Kind: "networking-regression-test", Source: "lab", Date: "2026-12-12", Notes: "net"},
	}
	if includeHW {
		evs = append(evs, compat.Evidence{Level: compat.EndToEndValidated, Kind: "hardware-test", Source: "hw", Date: "2026-12-20", Notes: "hw", VerifiedHardware: true})
	}
	return compat.Registry{
		Version: 2,
		Devices: []compat.Device{{
			Manufacturer:            "GL.iNet",
			Family:                  "OpenWrt",
			Model:                   "GL-MT3000",
			Revision:                "v1.0",
			Firmware:                "23.05.4",
			FirmwareFamily:          "OpenWrt",
			Region:                  "GLOBAL",
			ISPCustomization:        "none",
			Architecture:            "aarch64_cortex-a53",
			ABIRequirements:         "musl",
			KernelRequirements:      ">=5.10.0",
			MinRAMBytes:             128 << 20,
			MinStorageBytes:         16 << 20,
			PackageSupport:          "opkg",
			PackageFormat:           "opk",
			RequiredPrivileges:      "root",
			RequiredSystemLibraries: []string{"libc"},
			StartupMechanism:        "procd",
			NetworkingCapabilities:  []string{"tun", "nftables"},
			AgentVersion:            "4.0.0",
			InstallMethod:           "opkg-signed",
			Recovery:                "uboot-tftp",
			RecoveryMethod:          "uboot-tftp",
			ApprovalStatus:          approval,
			Evidence:                evs,
		}},
	}
}

func TestBuildPlanBlocksUnverifiedAndGeneratesFullAuthorizedPlan(t *testing.T) {
	// Unverified / unapproved profile must produce BLOCKED or REQUIRES_MANUAL_REVIEW with zero executable steps.
	planBlocked, err := BuildPlan(AuthorizationRequest{
		Identity: testIdentity(discovery.ConfidenceVerified, 256<<20, 64<<20),
		Registry: testRegistry(compat.ApprovalUnapproved, false),
	})
	if err != nil {
		t.Fatalf("BuildPlan unapproved: %v", err)
	}
	if planBlocked.Decision == DecisionAuthorized || len(planBlocked.ExecutableSteps) != 0 || planBlocked.AutomaticInstallAvailable {
		t.Fatalf("expected non-executable blocked/review plan, got %+v", planBlocked)
	}

	// Conflicting identity must yield BLOCKED with no executable steps.
	conflictID := testIdentity(discovery.ConfidenceConflicting, 256<<20, 64<<20)
	conflictID.Conflicts = []discovery.FieldConflict{{Field: "model", Values: []string{"A", "B"}, Severity: "critical"}}
	planConflict, err := BuildPlan(AuthorizationRequest{
		Identity:        conflictID,
		Registry:        testRegistry(compat.ApprovalApproved, true),
		OwnerAuthorized: true,
	})
	if err != nil {
		t.Fatalf("BuildPlan conflict: %v", err)
	}
	if planConflict.Decision != DecisionBlocked || len(planConflict.ExecutableSteps) != 0 {
		t.Fatalf("expected BLOCKED plan on conflict, got %+v", planConflict)
	}

	// Fully checked authorized plan yields complete plan details and deterministic digest.
	req := AuthorizationRequest{
		Identity:                   testIdentity(discovery.ConfidenceVerified, 256<<20, 64<<20),
		Registry:                   testRegistry(compat.ApprovalApproved, false),
		OwnerAuthorized:            true,
		OwnerActor:                 "owner@local",
		PackageVerified:            true,
		PackageDigest:              "deadbeef01234567",
		PackageTarget:              "aarch64_cortex-a53/musl",
		PackageSizeBytes:           8 << 20,
		RequiredRAMBytes:           32 << 20,
		BackupVerified:             true,
		BackupPath:                 "/var/backups/aegis-preinstall.tar.gz",
		RecoveryVerified:           true,
		LocalManagementAvailable:   true,
		VendorRestrictionsChecked:  true,
		SignatureRestrictionsClear: true,
	}
	planOK, err := BuildPlan(req)
	if err != nil {
		t.Fatalf("BuildPlan ready: %v", err)
	}
	if planOK.Decision != DecisionAuthorized || planOK.PlanDigest == "" || len(planOK.Checks) != 15 {
		t.Fatalf("expected full 15-check authorized plan, got %+v", planOK)
	}
	if planOK.AutomaticInstallAvailable {
		t.Fatal("automatic install must stay false without physical hardware-validated approval")
	}
	if len(planOK.FilesToCreate) == 0 || planOK.FirewallImpact == "" || planOK.RollbackProcedure == "" || planOK.ValidationProcedure == "" {
		t.Fatalf("missing mandatory plan documentation fields: %+v", planOK)
	}

	// Backward compatibility of legacy Evaluate helper.
	legacy, err := Evaluate(compat.Registry{Version: 1}, compat.Key{Manufacturer: "a", Model: "b", Revision: "1", Firmware: "1", Region: "US", ISPCustomization: "none"}, Preconditions{})
	if err != nil || legacy.AutomaticInstallAvailable {
		t.Fatalf("unexpected legacy Evaluate output: %+v err=%v", legacy, err)
	}
}
