// Package provisioning orchestrates owner-authorized router package validation,
// hardware resource checks, backup, atomic installation, agent verification,
// and automatic rollback on failure.
package provisioning

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"aegis-core/v4/compat"
	"aegis-core/v4/updateverify"
)

type PackageBundle struct {
	Product       string
	Platform      string
	TargetArch    string
	MinRAMBytes   uint64
	MinFlashBytes uint64
	PublicKey     ed25519.PublicKey
	ManifestJSON  []byte
	Artifact      []byte
	MinSequence   uint64
}

// AgentConfig is the owner-supplied router agent configuration. Paths are
// router-side absolute POSIX paths, never host paths. Fields that the OpenWrt
// init script already defaults (TUNName, HomeHelper, IPBin) may be left empty;
// everything else required by deploy/openwrt/aegis-v4.init must be supplied.
type AgentConfig struct {
	RouterDeviceID string
	ControlURL     string
	HomeAddress    string
	HomeWAN        string
	// HomeNetwork is the logical netifd interface name used by the WAN hotplug
	// hook (for example "wan"), distinct from the kernel device in HomeWAN.
	HomeNetwork string
	// SourcePrefix is the single session-owned IPv4 prefix. Source6Prefix is an
	// optional routed global IPv6 prefix.
	SourcePrefix  string
	Source6Prefix string
	// DenyDestinations must contain at least one protected prefix.
	DenyDestinations []string

	CertificatePath  string
	PrivateKeyPath   string
	DeviceCAPath     string
	ClientSPKISHA256 string
	StatusURL        string
	StatusCA         string

	TUNName    string
	HomeHelper string
	IPBin      string

	ViaRelay        bool
	RelayServerName string
	RelayCAPath     string
	RelayCertPath   string
	RelayKeyPath    string
	RelaySecretPath string

	// EnrollmentKey remains available to callers that stage enrollment
	// material; the OpenWrt target does not write it into UCI.
	EnrollmentKey string
}

type AgentHealth struct {
	Running        bool   `json:"running"`
	RouterDeviceID string `json:"router_device_id"`
	FirewallReady  bool   `json:"firewall_ready"`
	TUNName        string `json:"tun_name"`
}

// RouterTarget abstracts the owner-authorized router transport (OpenWrt SSH/ubus
// or a deterministic virtual target for integration testing).
type RouterTarget interface {
	Inspect(ctx context.Context) ([]compat.Observation, compat.HardwareSpecs, error)
	CreateBackup(ctx context.Context) (string, error)
	StageArtifact(ctx context.Context, remotePath string, artifact []byte, sha256Hex string) error
	InstallPackage(ctx context.Context, remotePath string, packageManager string) error
	ConfigureAndStartAgent(ctx context.Context, cfg AgentConfig) error
	VerifyAgentHealth(ctx context.Context) (AgentHealth, error)
	Rollback(ctx context.Context, backupID string) error
}

type Request struct {
	OwnerAuthorized   bool
	Assessment        compat.CompatibilityAssessment
	Bundle            PackageBundle
	AgentConfig       AgentConfig
	SequenceStatePath string
	Now               time.Time
}

type Result struct {
	ProvisioningID string                `json:"provisioning_id"`
	Manifest       updateverify.Manifest `json:"manifest"`
	BackupID       string                `json:"backup_id,omitempty"`
	Health         AgentHealth           `json:"health"`
	Installed      bool                  `json:"installed"`
	RolledBack     bool                  `json:"rolled_back"`
	FailureStage   string                `json:"failure_stage,omitempty"`
}

// Provision executes the complete owner-authorized router installation workflow:
// authorization check -> manifest & artifact signature verification -> hardware
// inspection & compatibility check -> backup -> stage & install -> agent start &
// verification -> sequence state commit, rolling back automatically on error.
func Provision(ctx context.Context, target RouterTarget, req Request) (Result, error) {
	var res Result
	if ctx == nil || target == nil {
		return res, errors.New("provisioning: context and target are required")
	}
	if !req.OwnerAuthorized {
		return res, errors.New("provisioning: explicit owner authorization is required")
	}
	if !req.Assessment.EligibleForSetupReview || req.Assessment.Device == nil {
		return res, errors.New("provisioning: router profile is not eligible for setup")
	}
	if req.Bundle.MinSequence == 0 {
		req.Bundle.MinSequence = 1
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}

	minSeq := req.Bundle.MinSequence
	if req.SequenceStatePath != "" {
		state, err := updateverify.LoadSequence(req.SequenceStatePath, req.Bundle.Product, req.Bundle.Platform)
		if err != nil {
			res.FailureStage = "sequence-load"
			return res, err
		}
		if state.Sequence >= minSeq {
			minSeq = state.Sequence
		}
	}

	manifest, err := updateverify.Verify(
		req.Bundle.ManifestJSON,
		req.Bundle.PublicKey,
		req.Bundle.Product,
		req.Bundle.Platform,
		minSeq,
		now,
	)
	if err != nil {
		res.FailureStage = "manifest-verify"
		return res, fmt.Errorf("provisioning manifest verification failed: %w", err)
	}
	res.Manifest = manifest

	if err := updateverify.VerifyArtifact(manifest, bytes.NewReader(req.Bundle.Artifact)); err != nil {
		res.FailureStage = "artifact-verify"
		return res, fmt.Errorf("provisioning artifact verification failed: %w", err)
	}

	obs, specs, err := target.Inspect(ctx)
	if err != nil {
		res.FailureStage = "target-inspect"
		return res, fmt.Errorf("provisioning target inspection failed: %w", err)
	}
	resolution, err := compat.ResolveIdentity(obs)
	if err != nil || len(resolution.Missing) != 0 || len(resolution.Conflicts) != 0 {
		res.FailureStage = "identity-verify"
		return res, errors.New("provisioning target identity is incomplete or ambiguous")
	}
	if resolution.Key != req.Assessment.Device.Key() {
		res.FailureStage = "identity-mismatch"
		return res, errors.New("provisioning target identity changed from reviewed profile")
	}
	if req.Bundle.TargetArch != "" && specs.Architecture != req.Bundle.TargetArch {
		res.FailureStage = "arch-mismatch"
		return res, fmt.Errorf("provisioning architecture mismatch: target=%s bundle=%s", specs.Architecture, req.Bundle.TargetArch)
	}
	if req.Bundle.MinRAMBytes > 0 && specs.RAMBytes < req.Bundle.MinRAMBytes {
		res.FailureStage = "insufficient-ram"
		return res, fmt.Errorf("provisioning target RAM %d below required %d", specs.RAMBytes, req.Bundle.MinRAMBytes)
	}
	if req.Bundle.MinFlashBytes > 0 && specs.FlashFreeBytes < req.Bundle.MinFlashBytes {
		res.FailureStage = "insufficient-flash"
		return res, fmt.Errorf("provisioning target flash %d below required %d", specs.FlashFreeBytes, req.Bundle.MinFlashBytes)
	}

	backupID, err := target.CreateBackup(ctx)
	if err != nil || strings.TrimSpace(backupID) == "" {
		res.FailureStage = "backup"
		if err == nil {
			err = errors.New("empty backup identifier")
		}
		return res, fmt.Errorf("provisioning backup failed: %w", err)
	}
	res.BackupID = backupID

	rollback := func(stage string, cause error) (Result, error) {
		res.FailureStage = stage
		if rbErr := target.Rollback(ctx, backupID); rbErr != nil {
			return res, fmt.Errorf("%s failed (%v); rollback also failed: %w", stage, cause, rbErr)
		}
		res.RolledBack = true
		return res, fmt.Errorf("%s failed (rolled back): %w", stage, cause)
	}

	remotePath := "/tmp/aegis-v4-" + manifest.Version + ".pkg"
	if err := target.StageArtifact(ctx, remotePath, req.Bundle.Artifact, manifest.SHA256); err != nil {
		return rollback("stage", err)
	}
	pkgMgr := specs.PackageManager
	if pkgMgr == "" {
		pkgMgr = "apk"
	}
	if err := target.InstallPackage(ctx, remotePath, pkgMgr); err != nil {
		return rollback("install", err)
	}
	if err := target.ConfigureAndStartAgent(ctx, req.AgentConfig); err != nil {
		return rollback("start-agent", err)
	}
	health, err := target.VerifyAgentHealth(ctx)
	if err != nil {
		return rollback("health-check", err)
	}
	if !health.Running || !health.FirewallReady || (req.AgentConfig.RouterDeviceID != "" && health.RouterDeviceID != req.AgentConfig.RouterDeviceID) {
		return rollback("health-assert", errors.New("agent health check failed"))
	}

	if req.SequenceStatePath != "" {
		if err := updateverify.RecordSequence(req.SequenceStatePath, updateverify.SequenceState{
			Product:  req.Bundle.Product,
			Platform: req.Bundle.Platform,
			Sequence: manifest.Sequence,
		}); err != nil {
			return rollback("sequence-commit", err)
		}
	}

	var idRaw [8]byte
	_, _ = rand.Read(idRaw[:])
	res.ProvisioningID = "prov-" + hex.EncodeToString(idRaw[:])
	res.Health = health
	res.Installed = true
	return res, nil
}
