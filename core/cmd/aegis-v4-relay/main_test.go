package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func runRelay(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-relay"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func relayArgs(dir string) []string {
	return []string{
		"-ack-incomplete",
		"-listen", "127.0.0.1:0",
		"-cert", filepath.Join(dir, "relay.pem"),
		"-key", filepath.Join(dir, "relay-key.pem"),
		"-client-ca", filepath.Join(dir, "client-ca.pem"),
		"-pair-secret", filepath.Join(dir, "secret"),
	}
}

func TestRunRelayRequiresAllFlags(t *testing.T) {
	if err := runRelay(t); err == nil {
		t.Fatal("accepted invocation without relay flags")
	}
}

func TestRunRelayRejectsMissingSecret(t *testing.T) {
	dir := t.TempDir()
	if err := runRelay(t, relayArgs(dir)...); err == nil {
		t.Fatal("accepted a missing pairing secret")
	}
}

func TestRunRelayRejectsShortSecret(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("too-short"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runRelay(t, relayArgs(dir)...); err == nil {
		t.Fatal("accepted a pairing secret that is not 32 bytes")
	}
}
