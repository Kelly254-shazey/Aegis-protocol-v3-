// Package installplan implements the evidence-aware installation authorization
// engine. It refuses to produce executable installation plans when identity,
// compatibility, packaging, authorization, or recovery evidence is incomplete.
package installplan

import (
	"aegis-core/v4/compat"
	"aegis-core/v4/discovery"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Preconditions are legacy caller-supplied assertions preserved for API compatibility.
type Preconditions struct {
	ExactIdentityConfirmed   bool `json:"exact_identity_confirmed"`
	OwnerAuthorized          bool `json:"owner_authorized"`
	RecoveryVerified         bool `json:"recovery_verified"`
	BackupVerified           bool `json:"backup_verified"`
	PackageSignatureVerified bool `json:"package_signature_verified"`
	PackageTargetVerified    bool `json:"package_target_verified"`
	ResourcesVerified        bool `json:"resources_verified"`
	LocalManagementAvailable bool `json:"local_management_available"`
}

// Plan represents the legacy prerequisite evaluation response.
type Plan struct {
	Compatibility             string       `json:"compatibility"`
	EvidenceLevel             compat.Level `json:"evidence_level"`
	EligibleForReview         bool         `json:"eligible_for_review"`
	AutomaticInstallAvailable bool         `json:"automatic_install_available"`
	Missing                   []string     `json:"missing"`
	Recommendation            string       `json:"recommendation"`
}

const (
	DecisionAuthorized   = "AUTHORIZED_PLAN_READY"
	DecisionBlocked      = "BLOCKED"
	DecisionManualReview = "REQUIRES_MANUAL_REVIEW"
)

// GateCheck captures the pass/fail result of one of the 15 mandatory checks.
type GateCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// ResourceBudget defines bounded RAM and flash/storage consumption for the agent.
type ResourceBudget struct {
	MaxRAMBytes           uint64 `json:"max_ram_bytes"`
	MaxStorageBytes       uint64 `json:"max_storage_bytes"`
	AvailableRAMBytes     uint64 `json:"available_ram_bytes"`
	AvailableStorageBytes uint64 `json:"available_storage_bytes"`
	WithinBudget          bool   `json:"within_budget"`
}

// AuthorizationRequest aggregates discovery, registry, package, backup, and owner gates.
type AuthorizationRequest struct {
	Identity                   discovery.AggregatedIdentity `json:"identity"`
	Registry                   compat.Registry              `json:"registry"`
	OwnerAuthorized            bool                         `json:"owner_authorized"`
	OwnerActor                 string                       `json:"owner_actor,omitempty"`
	PackageVerified            bool                         `json:"package_verified"`
	PackageDigest              string                       `json:"package_digest,omitempty"`
	PackageTarget              string                       `json:"package_target,omitempty"`
	PackageSizeBytes           uint64                       `json:"package_size_bytes,omitempty"`
	RequiredRAMBytes           uint64                       `json:"required_ram_bytes,omitempty"`
	BackupVerified             bool                         `json:"backup_verified"`
	BackupPath                 string                       `json:"backup_path,omitempty"`
	RecoveryVerified           bool                         `json:"recovery_verified"`
	LocalManagementAvailable   bool                         `json:"local_management_available"`
	VendorRestrictionsChecked  bool                         `json:"vendor_restrictions_checked"`
	SignatureRestrictionsClear bool                         `json:"signature_restrictions_clear"`
	TargetServiceName          string                       `json:"target_service_name,omitempty"`
}

// AuthorizationPlan is the complete, digest-bound installation plan.
type AuthorizationPlan struct {
	PlanID                    string            `json:"plan_id"`
	PlanDigest                string            `json:"plan_digest"`
	CreatedAt                 time.Time         `json:"created_at"`
	Decision                  string            `json:"decision"`
	CompatibilityStatus       compat.Status     `json:"compatibility_status"`
	EvidenceLevel             compat.Level      `json:"evidence_level"`
	AutomaticInstallAvailable bool              `json:"automatic_install_available"`
	TargetIdentity            *compat.Key       `json:"target_identity,omitempty"`
	CompatibilityEvidence     []compat.Evidence `json:"compatibility_evidence,omitempty"`
	Checks                    []GateCheck       `json:"checks"`
	RequiredDependencies      []string          `json:"required_dependencies,omitempty"`
	InstallationMethod        string            `json:"installation_method,omitempty"`
	RequiredPrivileges        string            `json:"required_privileges,omitempty"`
	FilesToCreate             []string          `json:"files_to_create,omitempty"`
	ConfigChanges             []string          `json:"config_changes,omitempty"`
	StartupChanges            []string          `json:"startup_changes,omitempty"`
	FirewallImpact            string            `json:"firewall_impact,omitempty"`
	NetworkingImpact          string            `json:"networking_impact,omitempty"`
	ResourceBudget            ResourceBudget    `json:"resource_budget"`
	BackupProcedure           string            `json:"backup_procedure,omitempty"`
	RollbackProcedure         string            `json:"rollback_procedure,omitempty"`
	RecoveryInstructions      string            `json:"recovery_instructions,omitempty"`
	ValidationProcedure       string            `json:"validation_procedure,omitempty"`
	ExpectedOutcome           string            `json:"expected_outcome,omitempty"`
	ExecutableSteps           []string          `json:"executable_steps,omitempty"`
	Missing                   []string          `json:"missing,omitempty"`
	BlockReasons              []string          `json:"block_reasons,omitempty"`
	Recommendation            string            `json:"recommendation"`
}

// BuildPlan verifies all 15 mandatory gates before producing an executable plan.
func BuildPlan(req AuthorizationRequest) (AuthorizationPlan, error) {
	now := time.Now().UTC()
	out := AuthorizationPlan{
		PlanID:                    fmt.Sprintf("plan-%d", now.UnixNano()),
		CreatedAt:                 now,
		Decision:                  DecisionManualReview,
		AutomaticInstallAvailable: false,
	}

	compatRep := compat.Evaluate(req.Identity, req.Registry, compat.EvalContext{
		OwnerAuthorized: req.OwnerAuthorized,
		PackageVerified: req.PackageVerified,
		BackupReady:     req.BackupVerified,
		RecoveryReady:   req.RecoveryVerified,
	})
	out.CompatibilityStatus = compatRep.Status
	out.EvidenceLevel = compatRep.EvidenceLevel
	out.TargetIdentity = compatRep.MatchedKey
	if compatRep.MatchedDevice != nil {
		out.CompatibilityEvidence = append([]compat.Evidence(nil), compatRep.MatchedDevice.Evidence...)
	}

	id := req.Identity
	exactIDOK := id.OverallConfidence != discovery.ConfidenceConflicting &&
		id.OverallConfidence != discovery.ConfidenceUnknown &&
		len(id.Conflicts) == 0 &&
		id.Fields.Manufacturer.Value != "" &&
		id.Fields.ProductModel.Value != ""
	hwRevOK := id.Fields.HardwareRevision.Value != "" && id.Fields.HardwareRevision.Confidence != discovery.ConfidenceUnknown
	fwOK := id.Fields.FirmwareName.Value != "" && id.Fields.FirmwareVersion.Value != ""
	archABIOK := id.Fields.CPUArchitecture.Value != "" && id.Fields.ABI.Value != ""
	if req.PackageTarget != "" && archABIOK {
		expectedPrefix := strings.ToLower(id.Fields.CPUArchitecture.Value + "/" + id.Fields.ABI.Value)
		if !strings.EqualFold(req.PackageTarget, expectedPrefix) {
			archABIOK = false
		}
	}

	minStore := req.PackageSizeBytes * 2
	if compatRep.MatchedDevice != nil && compatRep.MatchedDevice.EffectiveMinStorage() > minStore {
		minStore = compatRep.MatchedDevice.EffectiveMinStorage()
	}
	minRAM := req.RequiredRAMBytes
	if compatRep.MatchedDevice != nil && compatRep.MatchedDevice.EffectiveMinRAM() > minRAM {
		minRAM = compatRep.MatchedDevice.EffectiveMinRAM()
	}
	storageOK := id.AvailableStorageBytes > 0 && (minStore == 0 || id.AvailableStorageBytes >= minStore)
	ramOK := id.AvailableRAMBytes > 0 && (minRAM == 0 || id.AvailableRAMBytes >= minRAM)

	out.ResourceBudget = ResourceBudget{
		MaxRAMBytes:           minRAM,
		MaxStorageBytes:       minStore,
		AvailableRAMBytes:     id.AvailableRAMBytes,
		AvailableStorageBytes: id.AvailableStorageBytes,
		WithinBudget:          storageOK && ramOK,
	}

	pkgCompatOK := compatRep.MatchedDevice != nil &&
		(compatRep.MatchedDevice.PackageFormat != "" || compatRep.MatchedDevice.PackageSupport != "") &&
		(id.Fields.PackageManager.Value != "" || len(id.InstalledPackageFormats) > 0)
	privOK := id.Fields.ExecutionPrivileges.Value != "" && !strings.Contains(strings.ToLower(id.Fields.ExecutionPrivileges.Value), "denied")
	startupOK := compatRep.MatchedDevice != nil && compatRep.MatchedDevice.StartupMechanism != "" &&
		strings.EqualFold(compatRep.MatchedDevice.StartupMechanism, id.Fields.InitSystem.Value)
	vendorOK := req.VendorRestrictionsChecked && (compatRep.MatchedDevice == nil || len(compatRep.MatchedDevice.SecurityRestrictions) == 0)
	sigClearOK := req.SignatureRestrictionsClear && !strings.Contains(strings.ToLower(id.Fields.SecureBootRestrictions.Value), "enforced")
	pkgAuthOK := req.PackageVerified && strings.TrimSpace(req.PackageDigest) != ""
	registryOK := compatRep.MatchedDevice != nil && compatRep.EvidenceLevel >= compat.Installable && compatRep.MatchedDevice.EffectiveApproval() == compat.ApprovalApproved
	authOK := req.OwnerAuthorized && req.LocalManagementAvailable
	recoveryOK := req.BackupVerified && req.RecoveryVerified && compatRep.MatchedDevice != nil && compatRep.MatchedDevice.Recovery != ""

	checks := []GateCheck{
		{"1_device_identity", exactIDOK, fmt.Sprintf("confidence=%s", id.OverallConfidence)},
		{"2_hardware_revision", hwRevOK, id.Fields.HardwareRevision.Value},
		{"3_firmware_identity", fwOK, id.Fields.FirmwareName.Value + " " + id.Fields.FirmwareVersion.Value},
		{"4_architecture_abi", archABIOK, id.Fields.CPUArchitecture.Value + "/" + id.Fields.ABI.Value},
		{"5_available_storage", storageOK, fmt.Sprintf("avail=%d min=%d", id.AvailableStorageBytes, minStore)},
		{"6_available_memory", ramOK, fmt.Sprintf("avail=%d min=%d", id.AvailableRAMBytes, minRAM)},
		{"7_package_compatibility", pkgCompatOK, id.Fields.PackageManager.Value},
		{"8_system_privileges", privOK, id.Fields.ExecutionPrivileges.Value},
		{"9_startup_compatibility", startupOK, id.Fields.InitSystem.Value},
		{"10_vendor_restrictions", vendorOK, "vendor restrictions checked"},
		{"11_firmware_signature_restrictions", sigClearOK, "firmware signature restrictions clear"},
		{"12_agent_package_authenticity", pkgAuthOK, req.PackageDigest},
		{"13_registry_evidence", registryOK, fmt.Sprintf("level=%d", compatRep.EvidenceLevel)},
		{"14_installation_authorization", authOK, req.OwnerActor},
		{"15_backup_and_recovery_readiness", recoveryOK, req.BackupPath},
	}
	out.Checks = checks

	for _, c := range checks {
		if !c.Passed {
			out.Missing = append(out.Missing, c.Name)
		}
	}
	out.BlockReasons = append(out.BlockReasons, compatRep.BlockReasons...)

	if id.OverallConfidence == discovery.ConfidenceConflicting || len(id.Conflicts) > 0 || compatRep.Status == compat.StatusBlocked || compatRep.Status == compat.StatusUnsupported {
		out.Decision = DecisionBlocked
		out.Recommendation = "BLOCKED: resolve identity conflicts, hardware incompatibility, or block status before review."
		out.PlanDigest = digestPlan(out)
		return out, nil
	}

	if len(out.Missing) > 0 {
		out.Decision = DecisionManualReview
		out.Recommendation = "REQUIRES_MANUAL_REVIEW: complete all missing verification, authorization, backup, and evidence gates."
		out.PlanDigest = digestPlan(out)
		return out, nil
	}

	dev := compatRep.MatchedDevice
	svcName := req.TargetServiceName
	if svcName == "" {
		svcName = "aegis-v4"
	}
	out.Decision = DecisionAuthorized
	out.AutomaticInstallAvailable = compatRep.AutoInstallAllowed
	out.RequiredDependencies = append([]string(nil), dev.RequiredSystemLibraries...)
	out.InstallationMethod = dev.InstallMethod
	out.RequiredPrivileges = dev.RequiredPrivileges
	out.FilesToCreate = []string{
		"/opt/aegis-v4/versions/<seq>-<sha256>",
		"/opt/aegis-v4/current",
		"/etc/config/" + svcName,
		"/etc/init.d/" + svcName,
	}
	out.ConfigChanges = []string{
		"Create disabled-by-default UCI/service config scoped to " + svcName + " without touching WAN/LAN/DHCP/DNS",
	}
	out.StartupChanges = []string{
		fmt.Sprintf("Register %s service script via %s (disabled until explicitly started)", svcName, dev.StartupMechanism),
	}
	out.FirewallImpact = "Adds isolated inet aegis_v4_home guard table and optional fw4 chain-pre/forward include; never flushes existing firewall rules."
	out.NetworkingImpact = "Adds dedicated TUN interface only while authenticated tunnel is active; preserves WAN, LAN, DHCP, DNS, Wi-Fi, and existing routes."
	out.BackupProcedure = "Create SHA-256 verified archive of pre-existing Aegis-touched paths and record pre-install WAN/LAN/route/firewall snapshot at " + req.BackupPath
	out.RollbackProcedure = "Stop new agent service, revert current symlink to previous verified version, restore backed-up Aegis-modified files, remove Aegis-created files, and verify previous service health."
	out.RecoveryInstructions = dev.Recovery + " (" + dev.Instructions + ")"
	out.ValidationProcedure = "Verify process_alive, agent_operational, backend_connected, networking_operational, and pre/post network preservation baseline."
	out.ExpectedOutcome = "Agent installed in isolated directory, verified healthy, enrolled separately, with baseline router networking preserved."
	out.ExecutableSteps = []string{
		"1. Verify signed package manifest, ABI, and SHA-256 digest",
		"2. Capture pre-install network baseline and scoped checksum backup",
		"3. Stage verified artifact atomically and update current release link",
		"4. Run bounded root-owned health verification and network preservation check",
	}
	out.Recommendation = "All 15 verification gates passed for owner-reviewed staged deployment."
	out.PlanDigest = digestPlan(out)
	return out, nil
}

func digestPlan(p AuthorizationPlan) string {
	copyPlan := p
	copyPlan.PlanID = ""
	copyPlan.PlanDigest = ""
	copyPlan.CreatedAt = time.Time{}
	raw, _ := json.Marshal(copyPlan)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Evaluate preserves compatibility with callers passing manual Preconditions.
func Evaluate(registry compat.Registry, key compat.Key, p Preconditions) (Plan, error) {
	if err := registry.Validate(); err != nil {
		return Plan{}, err
	}
	if err := key.Validate(); err != nil {
		return Plan{}, err
	}
	result := Plan{Compatibility: "unknown", Missing: []string{}, AutomaticInstallAvailable: false}
	device, found := registry.Find(key)
	if !found {
		result.Missing = append(result.Missing, "exact compatibility evidence")
		result.Recommendation = "Do not install; obtain exact model, revision, firmware and recovery evidence."
		return result, nil
	}
	result.Compatibility = "evidence-recorded-not-independently-verified"
	result.EvidenceLevel = device.Assessment()
	if result.EvidenceLevel < compat.Installable {
		result.Missing = append(result.Missing, "installability evidence")
	}
	if !p.ExactIdentityConfirmed {
		result.Missing = append(result.Missing, "confirmed exact identity")
	}
	if !p.OwnerAuthorized {
		result.Missing = append(result.Missing, "explicit owner authorization")
	}
	if !p.RecoveryVerified {
		result.Missing = append(result.Missing, "verified device-specific recovery")
	}
	if !p.BackupVerified {
		result.Missing = append(result.Missing, "verified backup")
	}
	if !p.PackageSignatureVerified {
		result.Missing = append(result.Missing, "verified package signature")
	}
	if !p.PackageTargetVerified {
		result.Missing = append(result.Missing, "verified package target")
	}
	if !p.ResourcesVerified {
		result.Missing = append(result.Missing, "verified device resources")
	}
	if !p.LocalManagementAvailable {
		result.Missing = append(result.Missing, "available local management")
	}
	if len(result.Missing) == 0 {
		result.EligibleForReview = true
		result.Recommendation = "Prerequisites reported; independently verify them. Automatic installation is not implemented."
	} else {
		result.Recommendation = "Do not install until missing prerequisites are independently verified."
	}
	return result, nil
}

// ErrAutomaticInstallUnavailable signals that automatic unattended install is blocked.
var ErrAutomaticInstallUnavailable = errors.New("automatic installation is unavailable: hardware-validated approval and owner confirmation required")
