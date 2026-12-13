package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func runEnroll(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-enroll"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func secretDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunEnrollRequiresAllFlags(t *testing.T) {
	if err := runEnroll(t); err == nil {
		t.Fatal("accepted invocation without enrolment flags")
	}
	if err := runEnroll(t, "-ack-incomplete"); err == nil {
		t.Fatal("accepted invocation with only -ack-incomplete")
	}
}

func TestRunEnrollRequiresPlainHTTPSOrigin(t *testing.T) {
	dir := secretDir(t)
	err := runEnroll(t,
		"-ack-incomplete",
		"-server", "http://control.example",
		"-server-ca", filepath.Join(dir, "server-ca.pem"),
		"-device-ca", filepath.Join(dir, "device-ca.pem"),
		"-token-file", filepath.Join(dir, "token"),
		"-output-dir", dir,
	)
	if err == nil {
		t.Fatal("accepted a non-HTTPS control-plane origin")
	}
}

func TestRunEnrollRejectsMalformedToken(t *testing.T) {
	dir := secretDir(t)
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("not-a-valid-token"), 0600); err != nil {
		t.Fatal(err)
	}
	err := runEnroll(t,
		"-ack-incomplete",
		"-server", "https://control.example",
		"-server-ca", filepath.Join(dir, "server-ca.pem"),
		"-device-ca", filepath.Join(dir, "device-ca.pem"),
		"-token-file", token,
		"-output-dir", dir,
	)
	if err == nil {
		t.Fatal("accepted a malformed enrolment token")
	}
}
