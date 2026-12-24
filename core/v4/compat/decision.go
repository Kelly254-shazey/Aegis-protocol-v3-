package compat

import (
	"aegis-core/v4/discovery"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Status encodes the 12 non-interchangeable router compatibility & deployment states.
type Status string

const (
	StatusDiscoverable           Status = "DISCOVERABLE"
	StatusIdentified             Status = "IDENTIFIED"
	StatusCompatible             Status = "COMPATIBLE"
	StatusInstallable            Status = "INSTALLABLE"
	StatusInstallationAuthorized Status = "INSTALLATION_AUTHORIZED"
	StatusInstalled              Status = "INSTALLED"
	StatusRunning                Status = "RUNNING"
	StatusNetworkingCapable      Status = "NETWORKING_CAPABLE"
	StatusFullyValidated         Status = "FULLY_VALIDATED"
	StatusUnsupported            Status = "UNSUPPORTED"
	StatusBlocked                Status = "BLOCKED"
	StatusRequiresManualReview   Status = "REQUIRES_MANUAL_REVIEW"
)

// EvalContext provides verified operational/authorization inputs to Evaluate.
type EvalContext struct {
	OwnerAuthorized   bool
	PackageVerified   bool
	BackupReady       bool
	RecoveryReady     bool
	Installed         bool
	Running           bool
	NetworkingCapable bool
	HardwareValidated bool
}

// DecisionReport is an authoritative, reproducible explanation of compatibility status.
type DecisionReport struct {
	Status              Status    `json:"status"`
	EvidenceLevel       Level     `json:"evidence_level"`
	AutoInstallAllowed  bool      `json:"auto_install_allowed"`
	InstallEligible     bool      `json:"install_eligible"`
	MatchedKey          *Key      `json:"matched_key,omitempty"`
	MatchedDevice       *Device   `json:"matched_device,omitempty"`
	MissingRequirements []string  `json:"missing_requirements,omitempty"`
	BlockReasons        []string  `json:"block_reasons,omitempty"`
	Reasons             []string  `json:"reasons"`
	EvaluatedAt         time.Time `json:"evaluated_at"`
}

// TransitionProof proves prerequisites required to promote a router compatibility state.
type TransitionProof struct {
	IdentityConfirmed    bool
	ExactMatchFound      bool
	RequirementsMet      bool
	InstallEvidenceFound bool
	OwnerAuthorized      bool
	PackageVerified      bool
	BackupReady          bool
	InstallSucceeded     bool
	HealthOperational    bool
	NetworkingVerified   bool
	HardwareValidated    bool
}

// Evaluate computes a deterministic compatibility decision from discovery identity,
// registry evidence, and authorization/runtime facts.
func Evaluate(id discovery.AggregatedIdentity, reg Registry, ctx EvalContext) DecisionReport {
	now := time.Now().UTC()
	rep := DecisionReport{
		Status:             StatusDiscoverable,
		EvidenceLevel:      Unknown,
		AutoInstallAllowed: false,
		InstallEligible:    false,
		EvaluatedAt:        now,
	}

	if err := reg.Validate(); err != nil {
		rep.Status = StatusBlocked
		rep.BlockReasons = append(rep.BlockReasons, "invalid compatibility registry: "+err.Error())
		rep.Reasons = append(rep.Reasons, "Registry validation failed; automatic actions blocked.")
		return rep
	}

	if id.OverallConfidence == discovery.ConfidenceConflicting || len(id.Conflicts) > 0 {
		rep.Status = StatusBlocked
		rep.BlockReasons = append(rep.BlockReasons, "conflicting discovery observations across sources")
		rep.Reasons = append(rep.Reasons, "Discovery sources disagree on hardware or firmware identity.")
		return rep
	}

	hasBasicHint := id.Fields.Manufacturer.Value != "" || id.Fields.ProductModel.Value != "" || id.TargetAddress != ""
	if !hasBasicHint || id.OverallConfidence == discovery.ConfidenceUnknown {
		rep.Status = StatusDiscoverable
		rep.MissingRequirements = append(rep.MissingRequirements, "device_identity")
		rep.Reasons = append(rep.Reasons, "Insufficient evidence to identify router.")
		return rep
	}

	// Minimum exact identity required before even matching against the registry.
	if id.Fields.Manufacturer.Value == "" || id.Fields.ProductModel.Value == "" ||
		id.Fields.HardwareRevision.Value == "" || id.Fields.FirmwareName.Value == "" ||
		id.Fields.FirmwareVersion.Value == "" || id.Fields.CPUArchitecture.Value == "" ||
		id.Fields.ABI.Value == "" {
		rep.Status = StatusDiscoverable
		rep.MissingRequirements = append(rep.MissingRequirements, "complete_hardware_firmware_abi_identity")
		rep.Reasons = append(rep.Reasons, "Partial discovery only (e.g., SSH or hint without full hardware revision, firmware, arch, and ABI).")
		return rep
	}

	if id.OverallConfidence != discovery.ConfidenceVerified && id.OverallConfidence != discovery.ConfidenceHigh {
		rep.Status = StatusRequiresManualReview
		rep.MissingRequirements = append(rep.MissingRequirements, "verified_or_high_confidence_identity")
		rep.Reasons = append(rep.Reasons, "Identity lacks verified or multi-source agreement.")
		return rep
	}

	region := id.Fields.Region.Value
	if region == "" {
		region = "GLOBAL"
	}
	isp := id.Fields.ISPCustomization.Value
	if isp == "" {
		isp = "none"
	}
	key := Key{
		Manufacturer:     id.Fields.Manufacturer.Value,
		Model:            id.Fields.ProductModel.Value,
		Revision:         id.Fields.HardwareRevision.Value,
		Firmware:         id.Fields.FirmwareVersion.Value,
		Region:           region,
		ISPCustomization: isp,
	}

	device, found := findMatchingProfile(reg, id, key)
	if !found {
		rep.Status = StatusRequiresManualReview
		rep.MissingRequirements = append(rep.MissingRequirements, "validated_registry_entry")
		rep.Reasons = append(rep.Reasons, "Router identified, but no matching evidence-backed profile exists in registry.")
		return rep
	}

	matchedKey := device.Key()
	rep.MatchedKey = &matchedKey
	rep.MatchedDevice = &device
	rep.EvidenceLevel = device.Assessment()

	switch device.EffectiveApproval() {
	case ApprovalBlocked, ApprovalDeprecated:
		rep.Status = StatusBlocked
		rep.BlockReasons = append(rep.BlockReasons, "registry profile status is "+device.EffectiveApproval())
		rep.Reasons = append(rep.Reasons, "Profile explicitly blocked or deprecated in compatibility registry.")
		return rep
	}

	if incompat := checkHardwareAndOSFit(id, device); len(incompat) > 0 {
		rep.Status = StatusUnsupported
		rep.MissingRequirements = append(rep.MissingRequirements, incompat...)
		rep.Reasons = append(rep.Reasons, "Identified router fails hardware, ABI, kernel, storage, RAM, or startup requirements.")
		return rep
	}

	if rep.EvidenceLevel < Discoverable {
		rep.Status = StatusIdentified
		rep.MissingRequirements = append(rep.MissingRequirements, "compatibility_evidence")
		rep.Reasons = append(rep.Reasons, "Identified device lacks structured compatibility evidence.")
		return rep
	}
	if rep.EvidenceLevel < Installable {
		rep.Status = StatusCompatible
		rep.MissingRequirements = append(rep.MissingRequirements, "installability_evidence")
		rep.Reasons = append(rep.Reasons, "Hardware/firmware specs align, but verified installability evidence is absent.")
		return rep
	}
	if device.EffectiveApproval() != ApprovalApproved {
		rep.Status = StatusRequiresManualReview
		rep.MissingRequirements = append(rep.MissingRequirements, "registry_approval")
		rep.Reasons = append(rep.Reasons, "Profile has not reached APPROVED status in compatibility registry.")
		return rep
	}

	// Installable but awaiting authorization/package/backup gates.
	if !ctx.OwnerAuthorized || !ctx.PackageVerified || !ctx.BackupReady || !ctx.RecoveryReady {
		rep.Status = StatusInstallable
		if !ctx.OwnerAuthorized {
			rep.MissingRequirements = append(rep.MissingRequirements, "owner_authorization")
		}
		if !ctx.PackageVerified {
			rep.MissingRequirements = append(rep.MissingRequirements, "verified_package")
		}
		if !ctx.BackupReady {
			rep.MissingRequirements = append(rep.MissingRequirements, "verified_backup")
		}
		if !ctx.RecoveryReady {
			rep.MissingRequirements = append(rep.MissingRequirements, "verified_recovery_plan")
		}
		rep.Reasons = append(rep.Reasons, "Profile is installable; explicit owner authorization and pre-install safety gates required.")
		return rep
	}

	rep.InstallEligible = true
	// Auto-install is strictly disabled unless profile has EndToEndValidated hardware evidence.
	if rep.EvidenceLevel >= EndToEndValidated && hasVerifiedHardwareEvidence(device) {
		rep.AutoInstallAllowed = true
	}

	if !ctx.Installed {
		rep.Status = StatusInstallationAuthorized
		rep.Reasons = append(rep.Reasons, "Exact identity, registry evidence, and explicit owner authorization satisfied.")
		return rep
	}
	if !ctx.Running {
		rep.Status = StatusInstalled
		rep.Reasons = append(rep.Reasons, "Agent installed; runtime operational status not yet verified.")
		return rep
	}
	if !ctx.NetworkingCapable {
		rep.Status = StatusRunning
		rep.Reasons = append(rep.Reasons, "Agent running; networking capability and baseline preservation pending verification.")
		return rep
	}
	if !ctx.HardwareValidated || rep.EvidenceLevel < EndToEndValidated || !hasFullValidationEvidence(device) {
		rep.Status = StatusNetworkingCapable
		rep.Reasons = append(rep.Reasons, "Agent networking verified; full hardware-in-the-loop validation gate incomplete.")
		return rep
	}
	rep.Status = StatusFullyValidated
	rep.Reasons = append(rep.Reasons, "All installation, runtime, recovery, networking, and physical-hardware validation gates passed.")
	return rep
}

func findMatchingProfile(reg Registry, id discovery.AggregatedIdentity, exact Key) (Device, bool) {
	if d, ok := reg.Find(exact); ok {
		return d, true
	}
	for _, d := range reg.Devices {
		if strings.EqualFold(d.Manufacturer, exact.Manufacturer) &&
			strings.EqualFold(d.Model, exact.Model) &&
			strings.EqualFold(d.Revision, exact.Revision) &&
			strings.EqualFold(d.Region, exact.Region) &&
			strings.EqualFold(d.ISPCustomization, exact.ISPCustomization) &&
			d.FirmwareVersionRange != "" &&
			MatchesVersionRange(id.Fields.FirmwareVersion.Value, d.FirmwareVersionRange) {
			return d, true
		}
	}
	return Device{}, false
}

func checkHardwareAndOSFit(id discovery.AggregatedIdentity, d Device) []string {
	var missing []string
	if d.Architecture != "" && id.Fields.CPUArchitecture.Value != "" && !strings.EqualFold(d.Architecture, id.Fields.CPUArchitecture.Value) {
		missing = append(missing, "cpu_architecture_mismatch")
	}
	if d.ABIRequirements != "" && id.Fields.ABI.Value != "" && !strings.EqualFold(d.ABIRequirements, id.Fields.ABI.Value) {
		missing = append(missing, "abi_mismatch")
	}
	if d.FirmwareFamily != "" && id.Fields.FirmwareName.Value != "" && !strings.EqualFold(d.FirmwareFamily, id.Fields.FirmwareName.Value) {
		missing = append(missing, "firmware_family_mismatch")
	}
	if d.KernelRequirements != "" && id.Fields.KernelVersion.Value != "" && !MatchesVersionRange(id.Fields.KernelVersion.Value, d.KernelRequirements) {
		missing = append(missing, "kernel_version_unsupported")
	}
	if minRAM := d.EffectiveMinRAM(); minRAM > 0 && id.AvailableRAMBytes > 0 && id.AvailableRAMBytes < minRAM {
		missing = append(missing, "insufficient_ram")
	}
	if minStore := d.EffectiveMinStorage(); minStore > 0 && id.AvailableStorageBytes > 0 && id.AvailableStorageBytes < minStore {
		missing = append(missing, "insufficient_storage")
	}
	if d.StartupMechanism != "" && id.Fields.InitSystem.Value != "" && !strings.EqualFold(d.StartupMechanism, id.Fields.InitSystem.Value) {
		missing = append(missing, "init_system_mismatch")
	}
	if d.StartupMechanism != "" && id.Fields.InitSystem.Value == "" {
		missing = append(missing, "unknown_init_system")
	}
	if id.Fields.SecureBootRestrictions.Value != "" && strings.Contains(strings.ToLower(id.Fields.SecureBootRestrictions.Value), "enforced") {
		missing = append(missing, "secure_boot_restriction")
	}
	return missing
}

func hasVerifiedHardwareEvidence(d Device) bool {
	for _, e := range d.Evidence {
		if e.Kind == "hardware-test" && e.VerifiedHardware {
			return true
		}
	}
	return false
}

func hasFullValidationEvidence(d Device) bool {
	var hasInstall, hasRuntime, hasNet, hasHW bool
	for _, e := range d.Evidence {
		switch e.Kind {
		case "install-test":
			hasInstall = true
		case "runtime-test":
			hasRuntime = true
		case "networking-regression-test":
			hasNet = true
		case "hardware-test":
			if e.Level == EndToEndValidated && e.VerifiedHardware {
				hasHW = true
			}
		}
	}
	return hasInstall && hasRuntime && hasNet && hasHW
}

// CanTransition enforces monotonic, evidence-gated state transitions.
func CanTransition(from, to Status, proof TransitionProof) error {
	if from == StatusBlocked || from == StatusUnsupported {
		if to != StatusRequiresManualReview && to != StatusDiscoverable {
			return fmt.Errorf("cannot promote %s directly to %s", from, to)
		}
		return nil
	}
	switch to {
	case StatusIdentified:
		if from != StatusDiscoverable || !proof.IdentityConfirmed {
			return errors.New("IDENTIFIED requires confirmed identity from DISCOVERABLE")
		}
	case StatusCompatible:
		if from != StatusIdentified || !proof.ExactMatchFound || !proof.RequirementsMet {
			return errors.New("COMPATIBLE requires IDENTIFIED exact match and hardware/OS fit")
		}
	case StatusInstallable:
		if from != StatusCompatible || !proof.InstallEvidenceFound {
			return errors.New("INSTALLABLE requires COMPATIBLE plus installability evidence")
		}
	case StatusInstallationAuthorized:
		if from != StatusInstallable || !proof.OwnerAuthorized || !proof.PackageVerified || !proof.BackupReady {
			return errors.New("INSTALLATION_AUTHORIZED requires INSTALLABLE, owner authorization, verified package, and verified backup")
		}
	case StatusInstalled:
		if from != StatusInstallationAuthorized || !proof.InstallSucceeded {
			return errors.New("INSTALLED requires prior INSTALLATION_AUTHORIZED and verified install completion")
		}
	case StatusRunning:
		if from != StatusInstalled || !proof.HealthOperational {
			return errors.New("RUNNING requires INSTALLED plus operational health check")
		}
	case StatusNetworkingCapable:
		if from != StatusRunning || !proof.NetworkingVerified {
			return errors.New("NETWORKING_CAPABLE requires RUNNING plus verified networking checks")
		}
	case StatusFullyValidated:
		if from != StatusNetworkingCapable || !proof.HardwareValidated {
			return errors.New("FULLY_VALIDATED requires NETWORKING_CAPABLE plus physical hardware validation")
		}
	case StatusBlocked, StatusUnsupported, StatusRequiresManualReview:
		return nil
	default:
		return fmt.Errorf("invalid target transition %s -> %s", from, to)
	}
	return nil
}

// MatchesVersionRange evaluates comma-separated exact or relational version clauses (`>=`, `<=`, `>`, `<`, `=`).
func MatchesVersionRange(actual, constraint string) bool {
	actual = strings.TrimSpace(actual)
	constraint = strings.TrimSpace(constraint)
	if actual == "" || constraint == "" {
		return false
	}
	for _, part := range strings.Split(constraint, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var op, target string
		switch {
		case strings.HasPrefix(part, ">="):
			op, target = ">=", strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, "<="):
			op, target = "<=", strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, ">"):
			op, target = ">", strings.TrimSpace(part[1:])
		case strings.HasPrefix(part, "<"):
			op, target = "<", strings.TrimSpace(part[1:])
		case strings.HasPrefix(part, "="):
			op, target = "=", strings.TrimSpace(part[1:])
		default:
			op, target = "=", part
		}
		cmp, ok := compareDottedVersions(actual, target)
		if !ok {
			if op == "=" && actual == target {
				continue
			}
			return false
		}
		switch op {
		case ">=":
			if cmp < 0 {
				return false
			}
		case "<=":
			if cmp > 0 {
				return false
			}
		case ">":
			if cmp <= 0 {
				return false
			}
		case "<":
			if cmp >= 0 {
				return false
			}
		case "=":
			if cmp != 0 {
				return false
			}
		}
	}
	return true
}

func compareDottedVersions(a, b string) (int, bool) {
	pa, okA := parseVersionParts(a)
	pb, okB := parseVersionParts(b)
	if !okA || !okB {
		return 0, false
	}
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1, true
		}
		if va > vb {
			return 1, true
		}
	}
	return 0, true
}

func parseVersionParts(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return nil, false
	}
	segs := strings.Split(v, ".")
	out := make([]int, 0, len(segs))
	for _, s := range segs {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}
