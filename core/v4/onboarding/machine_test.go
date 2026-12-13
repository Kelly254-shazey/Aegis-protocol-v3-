package onboarding

import (
	"net/netip"
	"testing"

	"aegis-core/v4/compat"
)

func fullRouterObservations() []compat.Observation {
	return []compat.Observation{
		{Field: compat.FieldManufacturer, Value: "BananaPi", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldModel, Value: "bananapi,bpi-r4", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRevision, Value: "mediatek/filogic", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldFirmware, Value: "OpenWrt 25.12.6", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRegion, Value: "global", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldISPCustomization, Value: "none", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
	}
}

func testRegistry(installable bool) compat.Registry {
	ev := []compat.Evidence{
		{Level: compat.Discoverable, Source: "openwrt-docs", Kind: "primary-documentation", Date: "2026-12-08", Notes: "documented board"},
	}
	if installable {
		ev = append(ev, compat.Evidence{
			Level: compat.Installable, Source: "lab-vm", Kind: "lab-test", Date: "2026-12-09", Notes: "verified package install",
		})
	}
	return compat.Registry{
		Version: 1,
		Devices: []compat.Device{{
			Manufacturer:     "BananaPi",
			Family:           "BPi-R4",
			Model:            "bananapi,bpi-r4",
			Revision:         "mediatek/filogic",
			Firmware:         "OpenWrt 25.12.6",
			Region:           "global",
			ISPCustomization: "none",
			Architecture:     "aarch64",
			RAMBytes:         4 << 30,
			FlashBytes:       1 << 30,
			InstallMethod:    "openwrt-apk",
			Evidence:         ev,
		}},
	}
}

func TestOnboardingHappyPathAndIdempotency(t *testing.T) {
	s, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	iface := compat.LocalIPv4Interface{Index: 3, Name: "wlan0", Address: netip.MustParseAddr("192.168.1.50"), Multicast: true}
	if err := s.ConfirmLocalNetwork(iface); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmLocalNetwork(iface); err != nil { // idempotent repeat
		t.Fatal(err)
	}
	gw := compat.GatewayCandidate{InterfaceIndex: 3, InterfaceName: "wlan0", LocalAddr: iface.Address, GatewayAddr: netip.MustParseAddr("192.168.1.1")}
	if err := s.SelectCandidateGateway(gw); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordIdentityEvidence(fullRouterObservations(), &compat.HardwareSpecs{Architecture: "aarch64", RAMBytes: 4 << 30, FlashFreeBytes: 512 << 20}); err != nil {
		t.Fatal(err)
	}
	// Cannot jump directly to authorization before compatibility & review.
	if err := s.AuthorizeProvisioning("yes"); err == nil {
		t.Fatal("authorized provisioning before compatibility decision")
	}
	assessment, err := s.EvaluateCompatibility(testRegistry(true))
	if err != nil || !assessment.EligibleForSetupReview {
		t.Fatalf("expected eligible assessment, got %+v, err=%v", assessment, err)
	}
	if err := s.EnterOwnerReview("Install signed aegis-v4 package on BPi-R4"); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizeProvisioning(""); err == nil {
		t.Fatal("accepted empty owner confirmation")
	}
	if err := s.AuthorizeProvisioning("owner-approved-install"); err != nil {
		t.Fatal(err)
	}
	if err := s.StartAgentVerification("prov-001"); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteRegistration("0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	if snap.State != StateRegistered || !snap.OwnerAuthorized || len(snap.History) < 9 {
		t.Fatalf("unexpected final snapshot: %+v", snap)
	}
}

func TestOnboardingBlocksUnsupportedAndOwnerCancel(t *testing.T) {
	s, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.ConfirmLocalNetwork(compat.LocalIPv4Interface{Index: 1, Name: "eth0", Address: netip.MustParseAddr("192.168.1.2")})
	_ = s.SelectCandidateGateway(compat.GatewayCandidate{GatewayAddr: netip.MustParseAddr("192.168.1.1")})
	_ = s.RecordIdentityEvidence(fullRouterObservations(), nil)

	// Registry only has Discoverable evidence, NOT Installable.
	assessment, err := s.EvaluateCompatibility(testRegistry(false))
	if err != nil {
		t.Fatal(err)
	}
	if assessment.EligibleForSetupReview || s.Snapshot().State != StateBlocked {
		t.Fatalf("expected blocked state for unverified installability, got %s", s.Snapshot().State)
	}

	// Owner cancel path from owner-review.
	s2, _ := NewSession()
	_ = s2.ConfirmLocalNetwork(compat.LocalIPv4Interface{Index: 1, Name: "eth0", Address: netip.MustParseAddr("192.168.1.2")})
	_ = s2.SelectCandidateGateway(compat.GatewayCandidate{GatewayAddr: netip.MustParseAddr("192.168.1.1")})
	_ = s2.RecordIdentityEvidence(fullRouterObservations(), nil)
	_, _ = s2.EvaluateCompatibility(testRegistry(true))
	_ = s2.EnterOwnerReview("review")
	if err := s2.CancelByOwner("changed mind"); err != nil {
		t.Fatal(err)
	}
	if s2.Snapshot().State != StateBlocked || s2.Snapshot().OwnerAuthorized {
		t.Fatalf("cancel did not block cleanly: %+v", s2.Snapshot())
	}
}
