package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aegis-core/v4/updateverify"
)

func runVerify(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-update-verify"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func writeSignedFixture(t *testing.T, dir, product, platform string, sequence uint64, artifact []byte) (manifestPath, artifactPath, keyPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(artifact)
	now := time.Now().Unix()
	m := updateverify.Manifest{
		Product: product, Platform: platform, Version: "1.2.3", Sequence: sequence,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(artifact)),
		Issued: now - 30, Expires: now + 3600,
	}
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed := append([]byte("aegis-v4-update-manifest-v1\x00"), payload...)
	envelope, err := json.Marshal(updateverify.Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, signed)),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath = filepath.Join(dir, "manifest.json")
	artifactPath = filepath.Join(dir, "artifact.bin")
	keyPath = filepath.Join(dir, "update.pub")
	if err = os.WriteFile(manifestPath, envelope, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(artifactPath, artifact, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pub, 0600); err != nil {
		t.Fatal(err)
	}
	return manifestPath, artifactPath, keyPath
}

func verifyArgs(manifest, artifact, key string, minimum uint64) []string {
	return []string{
		"-manifest", manifest,
		"-artifact", artifact,
		"-public-key", key,
		"-product", "aegis",
		"-platform", "linux-amd64",
		"-minimum-sequence", fmt.Sprint(minimum),
	}
}

func TestRunVerifyRequiresInputs(t *testing.T) {
	if err := runVerify(t); err == nil {
		t.Fatal("accepted invocation without required inputs")
	}
}

func TestRunVerifyAcceptsSignedArtifact(t *testing.T) {
	dir := t.TempDir()
	manifest, artifact, key := writeSignedFixture(t, dir, "aegis", "linux-amd64", 5, []byte("verified-bytes"))
	if err := runVerify(t, verifyArgs(manifest, artifact, key, 1)...); err != nil {
		t.Fatal(err)
	}
}

func TestRunVerifyRejectsSequenceBelowFloor(t *testing.T) {
	dir := t.TempDir()
	manifest, artifact, key := writeSignedFixture(t, dir, "aegis", "linux-amd64", 5, []byte("bytes"))
	if err := runVerify(t, verifyArgs(manifest, artifact, key, 6)...); err == nil {
		t.Fatal("accepted a sequence below the caller floor")
	}
}

func TestRunVerifyRejectsTamperedArtifact(t *testing.T) {
	dir := t.TempDir()
	manifest, artifact, key := writeSignedFixture(t, dir, "aegis", "linux-amd64", 5, []byte("original"))
	if err := os.WriteFile(artifact, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runVerify(t, verifyArgs(manifest, artifact, key, 1)...); err == nil {
		t.Fatal("accepted a tampered artifact")
	}
}

func TestRunVerifyUsesDurableSequenceState(t *testing.T) {
	dir := t.TempDir()
	manifest, artifact, key := writeSignedFixture(t, dir, "aegis", "linux-amd64", 5, []byte("bytes"))
	statePath := filepath.Join(dir, "sequence.json")
	if err := updateverify.RecordSequence(statePath, updateverify.SequenceState{Product: "aegis", Platform: "linux-amd64", Sequence: 5}); err != nil {
		t.Fatal(err)
	}
	args := append(verifyArgs(manifest, artifact, key, 1), "-state", statePath)
	if err := runVerify(t, args...); err != nil {
		t.Fatal(err)
	}
	// A durable sequence ahead of the manifest must still reject the update.
	if err := updateverify.RecordSequence(statePath, updateverify.SequenceState{Product: "aegis", Platform: "linux-amd64", Sequence: 6}); err != nil {
		t.Fatal(err)
	}
	if err := runVerify(t, args...); err == nil {
		t.Fatal("accepted a manifest behind durable state")
	}
}

func TestRunVerifyRejectsShortPublicKey(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "short.pub")
	if err := os.WriteFile(key, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, artifact, _ := writeSignedFixture(t, dir, "aegis", "linux-amd64", 5, []byte("bytes"))
	if err := runVerify(t, verifyArgs(manifest, artifact, key, 1)...); err == nil {
		t.Fatal("accepted a short public key")
	}
}
