package compat

import (
	"aegis-core/v4/discovery"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func sampleIdentity(conf discovery.Confidence) discovery.AggregatedIdentity {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mk := func(val string) discovery.ObservedField {
		return discovery.ObservedField{Value: val, Method: "ssh-preflight", EvidenceSource: "test", Confidence: conf, Timestamp: now, Verified: conf == discovery.ConfidenceVerified}
	}
	return discovery.AggregatedIdentity{
		TargetAddress:          "192.168.8.1",
		OverallConfidence:      conf,
		AvailableRAMBytes:      256 << 20,
		AvailableStorageBytes:  64 << 20,
		NetworkingCapabilities: []string{"tun", "nftables", "fw4", "ipv4-forward"},
		Fields: discovery.FieldSet{
			Manufacturer:     mk("GL.iNet"),
			ProductModel:     mk("GL-MT3000"),
			HardwareRevision: mk("v1.0"),
			BoardID:          mk("glinet,gl-mt3000"),
			CPUArchitecture:  mk("aarch64_cortex-a53"),
			ABI:              mk("musl"),
			FirmwareName:     mk("OpenWrt"),
			FirmwareVersion:  mk("23.05.4"),
			KernelVersion:    mk("5.15.162"),
			PackageManager:   mk("opkg"),
			InitSystem:       mk("procd"),
			Region:           mk("GLOBAL"),
			ISPCustomization: mk("none"),
			AvailableRAM:     mk("268435456"),
			AvailableStorage: mk("67108864"),
		},
	}
}

func fullTestDevice(approval string) Device {
	return Device{
		Manufacturer:            "GL.iNet",
		Family:                  "OpenWrt",
		Model:                   "GL-MT3000",
		Revision:                "v1.0",
		Firmware:                "23.05.4",
		FirmwareFamily:          "OpenWrt",
		FirmwareVersionRange:    ">=23.05.0,<24.0.0",
		Region:                  "GLOBAL",
		ISPCustomization:        "none",
		Architecture:            "aarch64_cortex-a53",
		ABIRequirements:         "musl",
		KernelRequirements:      ">=5.10.0",
		RAMBytes:                128 << 20,
		FlashBytes:              16 << 20,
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
		Recovery:                "sysupgrade-or-uboot-tftp",
		RecoveryMethod:          "uboot-tftp",
		ApprovalStatus:          approval,
		LastValidationDate:      "2026-12-20",
		RegistryVersion:         2,
		Evidence: []Evidence{
			{Level: Discoverable, Kind: "manufacturer-documentation", Source: "vendor-spec", Date: "2026-12-01", Notes: "specs"},
			{Level: Installable, Kind: "install-test", Source: "lab-1", Date: "2026-12-10", Notes: "installed"},
			{Level: Runnable, Kind: "runtime-test", Source: "lab-1", Date: "2026-12-11", Notes: "daemon ran"},
			{Level: NetworkingCapable, Kind: "networking-regression-test", Source: "lab-1", Date: "2026-12-12", Notes: "tun/fw4"},
			{Level: EndToEndValidated, Kind: "hardware-test", Source: "lab-hw-1", Date: "2026-12-20", Notes: "physical hw", VerifiedHardware: true},
		},
	}
}

func TestDecisionEngineStatesAndSafetyBlocks(t *testing.T) {
	// Conflicting identity must always block.
	conf := sampleIdentity(discovery.ConfidenceConflicting)
	conf.Conflicts = []discovery.FieldConflict{{Field: "product_model", Values: []string{"GL-MT3000", "Archer"}, Severity: "critical"}}
	rep := Evaluate(conf, Registry{Version: 2, Devices: []Device{fullTestDevice(ApprovalApproved)}}, EvalContext{OwnerAuthorized: true})
	if rep.Status != StatusBlocked || rep.AutoInstallAllowed {
		t.Fatalf("expected BLOCKED on conflicting identity, got %+v", rep)
	}

	// Empty registry yields UNSUPPORTED / REQUIRES_MANUAL_REVIEW and never allows install.
	ver := sampleIdentity(discovery.ConfidenceVerified)
	repEmpty := Evaluate(ver, Registry{Version: 1, Devices: nil}, EvalContext{OwnerAuthorized: true})
	if repEmpty.Status != StatusRequiresManualReview && repEmpty.Status != StatusUnsupported {
		t.Fatalf("expected manual review or unsupported for empty registry, got %+v", repEmpty)
	}
	if repEmpty.AutoInstallAllowed {
		t.Fatal("auto install must be false for empty registry")
	}

	// SSH-only partial observation without firmware/ABI/hardware evidence cannot become COMPATIBLE.
	sshOnly := discovery.AggregatedIdentity{
		TargetAddress:     "192.168.1.1",
		OverallConfidence: discovery.ConfidencePartial,
		Fields: discovery.FieldSet{
			Manufacturer: discovery.ObservedField{Value: "GL.iNet", Method: "ssh-preflight", Confidence: discovery.ConfidencePartial},
		},
	}
	repSSH := Evaluate(sshOnly, Registry{Version: 2, Devices: []Device{fullTestDevice(ApprovalApproved)}}, EvalContext{OwnerAuthorized: true})
	if repSSH.Status != StatusDiscoverable {
		t.Fatalf("expected DISCOVERABLE for partial SSH-only hint, got %s", repSSH.Status)
	}

	// Community docs alone cannot satisfy Installable.
	commDev := fullTestDevice(ApprovalApproved)
	commDev.Evidence = []Evidence{
		{Level: Discoverable, Kind: "community-documentation", Source: "wiki", Date: "2026-12-01", Notes: "wiki"},
		{Level: Installable, Kind: "community-documentation", Source: "wiki", Date: "2026-12-01", Notes: "forum"},
	}
	if err := (Registry{Version: 2, Devices: []Device{commDev}}).Validate(); err == nil {
		t.Fatal("expected community-documentation for Installable level to be rejected")
	}

	// Approved hardware-validated profile: installable -> authorized -> installed -> running -> networking -> fully validated.
	reg := Registry{Version: 2, Devices: []Device{fullTestDevice(ApprovalApproved)}}
	repInst := Evaluate(ver, reg, EvalContext{OwnerAuthorized: false, PackageVerified: true, BackupReady: true, RecoveryReady: true})
	if repInst.Status != StatusInstallable || repInst.AutoInstallAllowed {
		t.Fatalf("expected INSTALLABLE without owner auth, got %+v", repInst)
	}
	repAuth := Evaluate(ver, reg, EvalContext{OwnerAuthorized: true, PackageVerified: true, BackupReady: true, RecoveryReady: true})
	if repAuth.Status != StatusInstallationAuthorized {
		t.Fatalf("expected INSTALLATION_AUTHORIZED, got %+v", repAuth)
	}
	repFull := Evaluate(ver, reg, EvalContext{
		OwnerAuthorized:   true,
		PackageVerified:   true,
		BackupReady:       true,
		RecoveryReady:     true,
		Installed:         true,
		Running:           true,
		NetworkingCapable: true,
		HardwareValidated: true,
	})
	if repFull.Status != StatusFullyValidated {
		t.Fatalf("expected FULLY_VALIDATED, got %+v", repFull)
	}
}

func TestTransitionRulesAndSignedRegistry(t *testing.T) {
	if err := CanTransition(StatusDiscoverable, StatusInstalled, TransitionProof{}); err == nil {
		t.Fatal("must reject skipping intermediate states to INSTALLED")
	}
	if err := CanTransition(StatusRunning, StatusFullyValidated, TransitionProof{HardwareValidated: false}); err == nil {
		t.Fatal("must reject promotion to FULLY_VALIDATED without hardware validation")
	}
	if err := CanTransition(StatusRunning, StatusNetworkingCapable, TransitionProof{NetworkingVerified: true}); err != nil {
		t.Fatalf("expected valid RUNNING -> NETWORKING_CAPABLE transition, got %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := Registry{Version: 2, RegistryVersion: "2026.12.24", Devices: []Device{fullTestDevice(ApprovalUnapproved)}}
	env, err := SignRegistry(reg, priv)
	if err != nil {
		t.Fatalf("SignRegistry: %v", err)
	}
	got, err := VerifySignedRegistry(env, pub)
	if err != nil || len(got.Devices) != 1 {
		t.Fatalf("VerifySignedRegistry: %v", err)
	}
	// Tampering fails verification.
	env[len(env)-3] ^= 0xff
	if _, err := VerifySignedRegistry(env, pub); err == nil {
		t.Fatal("expected tampered signed registry rejection")
	}
}
