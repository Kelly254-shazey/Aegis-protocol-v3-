package installer

import (
	"aegis-core/v4/updateverify"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeSignedRelease(t *testing.T, priv ed25519.PrivateKey, seq uint64, content []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	artPath := filepath.Join(dir, "aegis-v4.bin")
	if err := os.WriteFile(artPath, content, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	now := time.Now().UTC()
	m := updateverify.Manifest{
		Product:  "aegis-v4-router",
		Platform: "linux-arm64",
		Version:  "4.0.1",
		Sequence: seq,
		SHA256:   hex.EncodeToString(sum[:]),
		Size:     int64(len(content)),
		Issued:   now.Unix() - 60,
		Expires:  now.Unix() + 3600,
	}
	payload, _ := json.Marshal(m)
	sig := ed25519.Sign(priv, append([]byte("aegis-v4-update-manifest-v1\x00"), payload...))
	env, _ := json.Marshal(updateverify.Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	})
	manPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manPath, env, 0600); err != nil {
		t.Fatal(err)
	}
	return manPath, artPath
}

type fakeServiceCtl struct {
	activeVersion string
	stoppedCalls  int
	startedCalls  []string
	failOnVersion string
}

func (f *fakeServiceCtl) Stop(ctx context.Context) error {
	f.stoppedCalls++
	return nil
}

func (f *fakeServiceCtl) Start(ctx context.Context, binaryPath string) error {
	f.startedCalls = append(f.startedCalls, binaryPath)
	f.activeVersion = binaryPath
	return nil
}

func (f *fakeServiceCtl) HealthCheck(ctx context.Context) error {
	if f.failOnVersion != "" && filepath.Base(f.activeVersion) == f.failOnVersion ||
		(f.failOnVersion != "" && len(f.activeVersion) > 0 && contains(f.activeVersion, f.failOnVersion)) {
		return errors.New("unhealthy release")
	}
	return nil
}

func contains(s, sub string) bool {
	return len(sub) > 0 && (s == sub || (len(s) >= len(sub) && indexStr(s, sub) >= 0))
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestInstallHealthFailureStopsAndRestoresPreviousService(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deployDir := filepath.Join(t.TempDir(), "deploy")
	if err := os.MkdirAll(deployDir, 0700); err != nil {
		t.Fatal(err)
	}
	svc := &fakeServiceCtl{}

	man1, art1 := makeSignedRelease(t, priv, 1, []byte("release-v1"))
	res1, err := Install(context.Background(), Options{
		DeployDir:              deployDir,
		ManifestPath:           man1,
		ArtifactPath:           art1,
		PublicKey:              pub,
		Product:                "aegis-v4-router",
		Platform:               "linux-arm64",
		InitialMinimumSequence: 1,
		OwnerAuthorized:        true,
		Service:                svc,
		AllowTestPerms:         true,
	})
	if err != nil {
		t.Fatalf("Install v1: %v", err)
	}

	// v2 fails health check -> must stop failed v2, switch back to v1, restart v1, and verify v1 health.
	man2, art2 := makeSignedRelease(t, priv, 2, []byte("release-v2-bad"))
	sum2 := sha256.Sum256([]byte("release-v2-bad"))
	svc.failOnVersion = "2-" + hex.EncodeToString(sum2[:])

	_, err = Install(context.Background(), Options{
		DeployDir:              deployDir,
		ManifestPath:           man2,
		ArtifactPath:           art2,
		PublicKey:              pub,
		Product:                "aegis-v4-router",
		Platform:               "linux-arm64",
		InitialMinimumSequence: 1,
		OwnerAuthorized:        true,
		Service:                svc,
		AllowTestPerms:         true,
	})
	if err == nil {
		t.Fatal("expected v2 health failure to fail install and roll back")
	}
	if svc.stoppedCalls < 2 {
		t.Fatalf("expected Stop called for failed service during rollback, got %d", svc.stoppedCalls)
	}
	if svc.activeVersion == "" || !contains(svc.activeVersion, res1.VersionName) {
		t.Fatalf("expected previous v1 (%s) restarted after rollback, got %s", res1.VersionName, svc.activeVersion)
	}

	// Anti-rollback floor must prevent replaying v1 after v1 is current (current.Sequence=1).
	if _, err := Install(context.Background(), Options{
		DeployDir:              deployDir,
		ManifestPath:           man1,
		ArtifactPath:           art1,
		PublicKey:              pub,
		Product:                "aegis-v4-router",
		Platform:               "linux-arm64",
		InitialMinimumSequence: 1,
		OwnerAuthorized:        true,
		Service:                svc,
		AllowTestPerms:         true,
	}); err == nil {
		t.Fatal("expected downgrade/reinstall at same sequence to be rejected")
	}

	// Unauthorized install without OwnerAuthorized must be refused.
	man3, art3 := makeSignedRelease(t, priv, 3, []byte("release-v3"))
	if _, err := Install(context.Background(), Options{
		DeployDir:              deployDir,
		ManifestPath:           man3,
		ArtifactPath:           art3,
		PublicKey:              pub,
		Product:                "aegis-v4-router",
		Platform:               "linux-arm64",
		InitialMinimumSequence: 1,
		OwnerAuthorized:        false,
		Service:                svc,
		AllowTestPerms:         true,
	}); err == nil {
		t.Fatal("expected unauthorized install rejection")
	}

	// Explicit Rollback after a healthy v3 install reverts cleanly to v1 and restarts v1.
	if _, err := Install(context.Background(), Options{
		DeployDir:              deployDir,
		ManifestPath:           man3,
		ArtifactPath:           art3,
		PublicKey:              pub,
		Product:                "aegis-v4-router",
		Platform:               "linux-arm64",
		InitialMinimumSequence: 1,
		OwnerAuthorized:        true,
		Service:                svc,
		AllowTestPerms:         true,
	}); err != nil {
		t.Fatalf("Install v3: %v", err)
	}
	rbRes, err := Rollback(context.Background(), deployDir, true, svc)
	if err != nil || rbRes.VersionName != res1.VersionName {
		t.Fatalf("expected rollback to v1 (%s), got %+v err=%v", res1.VersionName, rbRes, err)
	}

	// Interrupted transaction.json crash recovery restores previous state cleanly.
	pending := Journal{Old: State{Sequence: 3, Current: res1.VersionName}, Candidate: "4-" + hex.EncodeToString(sum2[:])}
	rawJ, _ := json.Marshal(pending)
	if err := os.WriteFile(filepath.Join(deployDir, "transaction.json"), rawJ, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, err := Recover(context.Background(), deployDir, true, svc)
	if err != nil || !recovered {
		t.Fatalf("expected crash recovery true, got %v err=%v", recovered, err)
	}
	if err := VerifyExecutableSecurity("relative/path", false); err == nil {
		t.Fatal("expected relative health executable path rejection")
	}
}
