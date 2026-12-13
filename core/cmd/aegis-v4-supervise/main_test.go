package main

import (
	"flag"
	"io"
	"os"
	"testing"
)

func runSupervise(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-supervise"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func TestRunSuperviseRequiresAbsoluteExecutable(t *testing.T) {
	if err := runSupervise(t); err == nil {
		t.Fatal("accepted invocation without acknowledgement or executable")
	}
	if err := runSupervise(t, "-ack-incomplete", "-executable", "relative/path"); err == nil {
		t.Fatal("accepted a relative executable path")
	}
}

func TestRunSuperviseRejectsInvalidRetryLimits(t *testing.T) {
	err := runSupervise(t,
		"-ack-incomplete",
		"-executable", os.Args[0],
		"-base-delay", "0s",
	)
	if err == nil {
		t.Fatal("accepted an invalid base retry delay")
	}
}
