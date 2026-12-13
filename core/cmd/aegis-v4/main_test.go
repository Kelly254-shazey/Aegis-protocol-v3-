package main

import (
	"flag"
	"io"
	"os"
	"testing"
)

func runMain(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func TestRunRequiresAcknowledgement(t *testing.T) {
	if err := runMain(t); err == nil {
		t.Fatal("accepted invocation without -ack-incomplete")
	}
}

func TestRunRequiresSessionInputs(t *testing.T) {
	if err := runMain(t, "-ack-incomplete"); err == nil {
		t.Fatal("accepted invocation without session inputs")
	}
}

func TestRunClientRequiresServerName(t *testing.T) {
	err := runMain(t,
		"-ack-incomplete",
		"-role", "client",
		"-endpoint", "127.0.0.1:443",
		"-cert", "cert.pem", "-key", "key.pem", "-ca", "ca.pem",
		"-source", "10.77.0.0/24",
		"-deny-destination", "192.168.0.0/16",
	)
	if err == nil {
		t.Fatal("accepted client without -server-name")
	}
}

func TestRunRejectsInvalidTUNName(t *testing.T) {
	err := runMain(t,
		"-ack-incomplete",
		"-role", "home",
		"-endpoint", "127.0.0.1:443",
		"-cert", "cert.pem", "-key", "key.pem", "-ca", "ca.pem",
		"-source", "10.77.0.0/24",
		"-deny-destination", "192.168.0.0/16",
		"-tun", "bad name",
	)
	if err == nil {
		t.Fatal("accepted an invalid TUN name")
	}
}

func TestRunRejectsNonCanonicalPrefix(t *testing.T) {
	err := runMain(t,
		"-ack-incomplete",
		"-role", "home",
		"-endpoint", "127.0.0.1:443",
		"-cert", "cert.pem", "-key", "key.pem", "-ca", "ca.pem",
		"-source", "10.77.0.9/24",
		"-deny-destination", "192.168.0.0/16",
	)
	if err == nil {
		t.Fatal("accepted a non-canonical source prefix")
	}
}
