package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func runSign(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-update-sign"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func writeEd25519PEM(t *testing.T, dir string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signing-key.pem")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunSignRequiresAcknowledgedInputs(t *testing.T) {
	if err := runSign(t); err == nil {
		t.Fatal("accepted invocation without acknowledgement or inputs")
	}
}

func TestRunSignWritesManifest(t *testing.T) {
	dir := t.TempDir()
	key := writeEd25519PEM(t, dir)
	artifact := filepath.Join(dir, "agent.apk")
	if err := os.WriteFile(artifact, []byte("packaged-agent-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "manifest.json")
	err := runSign(t,
		"-ack-incomplete",
		"-private-key", key,
		"-artifact", artifact,
		"-output", out,
		"-product", "aegis",
		"-platform", "linux-amd64",
		"-version", "1.2.3",
		"-sequence", "4",
		"-validity", "1h",
	)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil || info.Size() == 0 {
		t.Fatalf("manifest not written: %v", err)
	}
}

func TestRunSignRejectsExistingOutput(t *testing.T) {
	dir := t.TempDir()
	key := writeEd25519PEM(t, dir)
	artifact := filepath.Join(dir, "agent.apk")
	if err := os.WriteFile(artifact, []byte("bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(out, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	err := runSign(t,
		"-ack-incomplete", "-private-key", key, "-artifact", artifact, "-output", out,
		"-product", "aegis", "-platform", "linux-amd64", "-version", "1.2.3", "-sequence", "4",
	)
	if err == nil {
		t.Fatal("overwrote an existing manifest")
	}
}

func TestRunSignRejectsNonEd25519Key(t *testing.T) {
	dir := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "rsa.pem")
	if err = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(dir, "agent.apk")
	if err = os.WriteFile(artifact, []byte("bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	err = runSign(t,
		"-ack-incomplete", "-private-key", key, "-artifact", artifact,
		"-output", filepath.Join(dir, "manifest.json"),
		"-product", "aegis", "-platform", "linux-amd64", "-version", "1.2.3", "-sequence", "4",
	)
	if err == nil {
		t.Fatal("accepted a non-Ed25519 signing key")
	}
}

func TestRunSignRejectsEmptyArtifact(t *testing.T) {
	dir := t.TempDir()
	key := writeEd25519PEM(t, dir)
	artifact := filepath.Join(dir, "empty.apk")
	if err := os.WriteFile(artifact, nil, 0600); err != nil {
		t.Fatal(err)
	}
	err := runSign(t,
		"-ack-incomplete", "-private-key", key, "-artifact", artifact,
		"-output", filepath.Join(dir, "manifest.json"),
		"-product", "aegis", "-platform", "linux-amd64", "-version", "1.2.3", "-sequence", "4",
	)
	if err == nil {
		t.Fatal("accepted an empty artifact")
	}
}
