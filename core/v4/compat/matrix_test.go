package compat

import (
	"aegis-core/v4/discovery"
	"testing"
	"time"
)

func TestCompatibilityMatrixAcrossArchitecturesAndFirmware(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	mk := func(v string) discovery.ObservedField {
		return discovery.ObservedField{Value: v, Method: "ssh-preflight", EvidenceSource: "matrix-sim", Confidence: discovery.ConfidenceVerified, Timestamp: now, Verified: true}
	}
	// Synthetic matrix profiles; NONE claim physical hardware validation.
	labReg := Registry{
		Version: 2,
		Devices: []Device{
			{
				Manufacturer: "GL.iNet", Family: "OpenWrt", Model: "GL-MT3000", Revision: "v1.0",
				Firmware: "23.05.4", FirmwareFamily: "OpenWrt", Region: "GLOBAL", ISPCustomization: "none",
				Architecture: "aarch64_cortex-a53", ABIRequirements: "musl", KernelRequirements: ">=5.10.0",
				MinRAMBytes: 128 << 20, MinStorageBytes: 16 << 20, PackageSupport: "opkg", PackageFormat: "opk",
				StartupMechanism: "procd", InstallMethod: "opkg-signed", Recovery: "uboot-tftp",
				ApprovalStatus: ApprovalUnapproved,
				Evidence: []Evidence{
					{Level: Discoverable, Kind: "manufacturer-documentation", Source: "spec", Date: "2026-12-01", Notes: "arm64"},
					{Level: Installable, Kind: "install-test", Source: "qemu-arm64", Date: "2026-12-10", Notes: "simulated"},
				},
			},
			{
				Manufacturer: "TP-Link", Family: "OpenWrt", Model: "Archer C7", Revision: "v5",
				Firmware: "23.05.4", FirmwareFamily: "OpenWrt", Region: "GLOBAL", ISPCustomization: "none",
				Architecture: "mips_24kc", ABIRequirements: "musl", KernelRequirements: ">=5.10.0",
				MinRAMBytes: 64 << 20, MinStorageBytes: 8 << 20, PackageSupport: "opkg", PackageFormat: "opk",
				StartupMechanism: "procd", InstallMethod: "opkg-signed", Recovery: "tftp",
				ApprovalStatus: ApprovalUnapproved,
				Evidence: []Evidence{
					{Level: Discoverable, Kind: "primary-documentation", Source: "spec", Date: "2026-12-01", Notes: "mips"},
				},
			},
			{
				Manufacturer: "LinuxGateway", Family: "Debian", Model: "Generic-x86_64", Revision: "rev1",
				Firmware: "12.8", FirmwareFamily: "Debian", Region: "GLOBAL", ISPCustomization: "none",
				Architecture: "x86_64", ABIRequirements: "glibc", KernelRequirements: ">=6.1.0",
				MinRAMBytes: 256 << 20, MinStorageBytes: 64 << 20, PackageSupport: "apt", PackageFormat: "deb",
				StartupMechanism: "systemd", InstallMethod: "deb-signed", Recovery: "systemd-rollback",
				ApprovalStatus: ApprovalUnapproved,
				Evidence: []Evidence{
					{Level: Discoverable, Kind: "primary-documentation", Source: "spec", Date: "2026-12-01", Notes: "x86_64"},
					{Level: Installable, Kind: "install-test", Source: "vm-x86_64", Date: "2026-12-10", Notes: "vm"},
				},
			},
		},
	}

	cases := []struct {
		name         string
		id           discovery.AggregatedIdentity
		wantStatus   Status
		wantAutoInst bool
	}{
		{
			name: "arm64-openwrt-musl-unapproved-requires-manual-review",
			id: discovery.AggregatedIdentity{
				OverallConfidence: discovery.ConfidenceVerified, AvailableRAMBytes: 256 << 20, AvailableStorageBytes: 64 << 20,
				Fields: discovery.FieldSet{
					Manufacturer: mk("GL.iNet"), ProductModel: mk("GL-MT3000"), HardwareRevision: mk("v1.0"),
					CPUArchitecture: mk("aarch64_cortex-a53"), ABI: mk("musl"), FirmwareName: mk("OpenWrt"),
					FirmwareVersion: mk("23.05.4"), KernelVersion: mk("5.15.162"), InitSystem: mk("procd"),
				},
			},
			wantStatus: StatusRequiresManualReview,
		},
		{
			name: "mips-openwrt-only-discoverable-evidence-is-compatible",
			id: discovery.AggregatedIdentity{
				OverallConfidence: discovery.ConfidenceVerified, AvailableRAMBytes: 128 << 20, AvailableStorageBytes: 16 << 20,
				Fields: discovery.FieldSet{
					Manufacturer: mk("TP-Link"), ProductModel: mk("Archer C7"), HardwareRevision: mk("v5"),
					CPUArchitecture: mk("mips_24kc"), ABI: mk("musl"), FirmwareName: mk("OpenWrt"),
					FirmwareVersion: mk("23.05.4"), KernelVersion: mk("5.15.162"), InitSystem: mk("procd"),
				},
			},
			wantStatus: StatusCompatible,
		},
		{
			name: "x86_64-debian-glibc-low-ram-unsupported",
			id: discovery.AggregatedIdentity{
				OverallConfidence: discovery.ConfidenceVerified, AvailableRAMBytes: 32 << 20, AvailableStorageBytes: 64 << 20,
				Fields: discovery.FieldSet{
					Manufacturer: mk("LinuxGateway"), ProductModel: mk("Generic-x86_64"), HardwareRevision: mk("rev1"),
					CPUArchitecture: mk("x86_64"), ABI: mk("glibc"), FirmwareName: mk("Debian"),
					FirmwareVersion: mk("12.8"), KernelVersion: mk("6.1.10"), InitSystem: mk("systemd"),
				},
			},
			wantStatus: StatusUnsupported,
		},
		{
			name: "vendor-locked-secure-boot-enforced-unsupported",
			id: discovery.AggregatedIdentity{
				OverallConfidence: discovery.ConfidenceVerified, AvailableRAMBytes: 256 << 20, AvailableStorageBytes: 64 << 20,
				Fields: discovery.FieldSet{
					Manufacturer: mk("GL.iNet"), ProductModel: mk("GL-MT3000"), HardwareRevision: mk("v1.0"),
					CPUArchitecture: mk("aarch64_cortex-a53"), ABI: mk("musl"), FirmwareName: mk("OpenWrt"),
					FirmwareVersion: mk("23.05.4"), KernelVersion: mk("5.15.162"), InitSystem: mk("procd"),
					SecureBootRestrictions: mk("enforced-vendor-signature"),
				},
			},
			wantStatus: StatusUnsupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := Evaluate(tc.id, labReg, EvalContext{OwnerAuthorized: true, PackageVerified: true, BackupReady: true, RecoveryReady: true})
			if rep.Status != tc.wantStatus {
				t.Fatalf("got status %s, want %s (reasons=%v missing=%v)", rep.Status, tc.wantStatus, rep.Reasons, rep.MissingRequirements)
			}
			if rep.AutoInstallAllowed != tc.wantAutoInst || rep.Status == StatusFullyValidated {
				t.Fatalf("matrix profile must never auto-install or claim FULLY_VALIDATED without hardware tests: %+v", rep)
			}
		})
	}
}
