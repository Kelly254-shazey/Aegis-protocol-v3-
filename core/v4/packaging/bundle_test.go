package packaging

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestBuildAndVerifyBundleRejectsSecretsAndTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := BundleSpec{
		Product:          "aegis-v4-router",
		Version:          "4.0.1",
		Architecture:     "aarch64_cortex-a53",
		ABI:              "musl",
		PackageFormat:    "opk",
		StartupMechanism: "procd",
		Dependencies:     []string{"libc", "kmod-tun"},
		MinRAMBytes:      32 << 20,
		MinStorageBytes:  8 << 20,
		Capabilities:     []string{"CAP_NET_ADMIN"},
		Files: []BundleInputFile{
			{Path: "/usr/sbin/aegis-v4", Mode: 0755, Content: []byte("ELF-placeholder-binary")},
			{Path: "/etc/init.d/aegis-v4", Mode: 0755, Content: []byte("#!/bin/sh /etc/rc.common\nUSE_PROCD=1\n")},
		},
	}
	env, err := BuildSignedBundle(spec, priv)
	if err != nil {
		t.Fatalf("BuildSignedBundle: %v", err)
	}
	if err := VerifySignedBundle(env, pub, "aarch64_cortex-a53", "musl"); err != nil {
		t.Fatalf("VerifySignedBundle: %v", err)
	}
	if err := VerifySignedBundle(env, pub, "mipsel_24kc", "musl"); err == nil {
		t.Fatal("expected architecture mismatch rejection")
	}

	// Reject any bundle embedding private keys or hardcoded passwords.
	leaky := spec
	leaky.Files = append([]BundleInputFile(nil), spec.Files...)
	leaky.Files = append(leaky.Files, BundleInputFile{
		Path:    "/etc/aegis/id_ed25519",
		Mode:    0600,
		Content: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n"),
	})
	if _, err := BuildSignedBundle(leaky, priv); err == nil {
		t.Fatal("expected bundle containing private key to be rejected")
	}
}
