package provisioning

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"aegis-core/v4/compat"
	"aegis-core/v4/updateverify"
)

type simTarget struct {
	obs          []compat.Observation
	specs        compat.HardwareSpecs
	failStage    string
	rolledBackTo string
	health       AgentHealth
}

func (t *simTarget) Inspect(context.Context) ([]compat.Observation, compat.HardwareSpecs, error) {
	if t.failStage == "inspect" {
		return nil, compat.HardwareSpecs{}, errors.New("simulated inspect error")
	}
	return t.obs, t.specs, nil
}
func (t *simTarget) CreateBackup(context.Context) (string, error) {
	return "backup-20261210", nil
}
func (t *simTarget) StageArtifact(context.Context, string, []byte, string) error {
	if t.failStage == "stage" {
		return errors.New("simulated stage failure")
	}
	return nil
}
func (t *simTarget) InstallPackage(context.Context, string, string) error {
	if t.failStage == "install" {
		return errors.New("simulated package install failure")
	}
	return nil
}
func (t *simTarget) ConfigureAndStartAgent(context.Context, AgentConfig) error {
	if t.failStage == "start" {
		return errors.New("simulated agent start failure")
	}
	return nil
}
func (t *simTarget) VerifyAgentHealth(context.Context) (AgentHealth, error) {
	if t.failStage == "health" {
		return AgentHealth{}, errors.New("simulated health timeout")
	}
	return t.health, nil
}
func (t *simTarget) Rollback(_ context.Context, id string) error {
	t.rolledBackTo = id
	return nil
}

func signedTestBundle(t *testing.T, artifact []byte, seq uint64) PackageBundle {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	now := time.Now()
	m := updateverify.Manifest{
		Product:  "aegis-router",
		Platform: "openwrt-filogic-aarch64",
		Version:  "4.0.1",
		Sequence: seq,
		SHA256:   hex.EncodeToString(sum[:]),
		Size:     int64(len(artifact)),
		Issued:   now.Unix(),
		Expires:  now.Add(24 * time.Hour).Unix(),
	}
	payload, _ := json.Marshal(m)
	sig := ed25519.Sign(priv, append([]byte("aegis-v4-update-manifest-v1\x00"), payload...))
	env, _ := json.Marshal(updateverify.Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
	return PackageBundle{
		Product:       "aegis-router",
		Platform:      "openwrt-filogic-aarch64",
		TargetArch:    "aarch64",
		MinRAMBytes:   256 << 20,
		MinFlashBytes: 32 << 20,
		PublicKey:     pub,
		ManifestJSON:  env,
		Artifact:      artifact,
		MinSequence:   1,
	}
}

func assessmentFixture() ([]compat.Observation, compat.CompatibilityAssessment) {
	obs := []compat.Observation{
		{Field: compat.FieldManufacturer, Value: "BananaPi", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldModel, Value: "bananapi,bpi-r4", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRevision, Value: "mediatek/filogic", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldFirmware, Value: "OpenWrt 25.12.6", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRegion, Value: "global", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldISPCustomization, Value: "none", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
	}
	dev := compat.Device{
		Manufacturer: "BananaPi", Model: "bananapi,bpi-r4", Revision: "mediatek/filogic",
		Firmware: "OpenWrt 25.12.6", Region: "global", ISPCustomization: "none",
	}
	return obs, compat.CompatibilityAssessment{
		Status:                     "eligible_for_owner_setup_review",
		Level:                      compat.Installable,
		EligibleForSetupReview:     true,
		RequiresOwnerAuthorization: true,
		Device:                     &dev,
	}
}

func TestProvisionSuccessAndRollbackProtection(t *testing.T) {
	obs, assessment := assessmentFixture()
	bundle := signedTestBundle(t, []byte("fake-signed-openwrt-package-payload"), 5)
	seqPath := filepath.Join(t.TempDir(), "seq.json")
	target := &simTarget{
		obs:    obs,
		specs:  compat.HardwareSpecs{Architecture: "aarch64", RAMBytes: 1 << 30, FlashFreeBytes: 128 << 20, PackageManager: "apk"},
		health: AgentHealth{Running: true, FirewallReady: true, RouterDeviceID: "router-1", TUNName: "aegis4"},
	}

	// Must fail without owner authorization.
	if _, err := Provision(context.Background(), target, Request{
		OwnerAuthorized: false, Assessment: assessment, Bundle: bundle,
	}); err == nil {
		t.Fatal("provisioned without owner authorization")
	}

	res, err := Provision(context.Background(), target, Request{
		OwnerAuthorized:   true,
		Assessment:        assessment,
		Bundle:            bundle,
		AgentConfig:       AgentConfig{RouterDeviceID: "router-1"},
		SequenceStatePath: seqPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Installed || res.RolledBack || res.ProvisioningID == "" {
		t.Fatalf("unexpected provision result: %+v", res)
	}

	// Downgrade attempt (sequence 4 < persisted 5) must fail before touching target.
	downgrade := signedTestBundle(t, []byte("older-package"), 4)
	if _, err := Provision(context.Background(), target, Request{
		OwnerAuthorized:   true,
		Assessment:        assessment,
		Bundle:            downgrade,
		SequenceStatePath: seqPath,
	}); err == nil {
		t.Fatal("accepted downgraded sequence")
	}
}

func TestProvisionRollsBackOnHealthFailure(t *testing.T) {
	obs, assessment := assessmentFixture()
	bundle := signedTestBundle(t, []byte("package-bytes"), 1)
	target := &simTarget{
		obs:       obs,
		specs:     compat.HardwareSpecs{Architecture: "aarch64", RAMBytes: 1 << 30, FlashFreeBytes: 128 << 20},
		failStage: "health",
	}
	res, err := Provision(context.Background(), target, Request{
		OwnerAuthorized: true,
		Assessment:      assessment,
		Bundle:          bundle,
	})
	if err == nil {
		t.Fatal("expected provisioning failure on health check")
	}
	if !res.RolledBack || target.rolledBackTo != "backup-20261210" || res.FailureStage != "health-check" {
		t.Fatalf("expected automatic rollback, got res=%+v rolledBackTo=%q", res, target.rolledBackTo)
	}

	// Tampered artifact must be rejected before backup/install.
	bad := bundle
	bad.Artifact = []byte("tampered")
	target2 := &simTarget{obs: obs, specs: target.specs}
	res2, err := Provision(context.Background(), target2, Request{
		OwnerAuthorized: true,
		Assessment:      assessment,
		Bundle:          bad,
	})
	if err == nil || res2.FailureStage != "artifact-verify" || target2.rolledBackTo != "" {
		t.Fatalf("expected pre-backup artifact-verify failure, got res=%+v err=%v", res2, err)
	}
}
