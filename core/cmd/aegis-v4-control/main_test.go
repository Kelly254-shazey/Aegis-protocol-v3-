package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func runControl(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-control"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func controlArgs(dir string) []string {
	return []string{
		"-ack-incomplete",
		"-listen", "127.0.0.1:0",
		"-tls-cert", filepath.Join(dir, "tls.pem"),
		"-tls-key", filepath.Join(dir, "tls-key.pem"),
		"-device-ca", filepath.Join(dir, "ca.pem"),
		"-device-ca-key", filepath.Join(dir, "ca-key.pem"),
		"-admin-token-file", filepath.Join(dir, "admin"),
		"-state", filepath.Join(dir, "state.json"),
	}
}

func TestRunControlRequiresAllFlags(t *testing.T) {
	if err := runControl(t); err == nil {
		t.Fatal("accepted invocation without control-plane flags")
	}
}

func TestRunControlRejectsMissingRegistry(t *testing.T) {
	dir := t.TempDir()
	args := append(controlArgs(dir), "-registry", filepath.Join(dir, "missing.json"))
	if err := runControl(t, args...); err == nil {
		t.Fatal("accepted a missing registry file")
	}
}

func TestRunControlRejectsInvalidCACertificate(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("not a PEM certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runControl(t, controlArgs(dir)...); err == nil {
		t.Fatal("accepted a non-PEM device CA")
	}
}
