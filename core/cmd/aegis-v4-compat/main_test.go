package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	"aegis-core/v4/compat"
)

func runCompat(t *testing.T, args ...string) error {
	t.Helper()
	oldArgs, oldCmd := os.Args, flag.CommandLine
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	os.Args = append([]string{"aegis-v4-compat"}, args...)
	t.Cleanup(func() {
		os.Args = oldArgs
		flag.CommandLine = oldCmd
	})
	return run()
}

func registryPath() string {
	return filepath.Join("..", "..", "..", "compatibility", "registry.json")
}

func TestRunCompatRequiresRegistryOrDiscover(t *testing.T) {
	if err := runCompat(t); err == nil {
		t.Fatal("accepted invocation without a registry or discovery")
	}
}

func TestRunCompatValidatesRegistry(t *testing.T) {
	if err := runCompat(t, "-registry", registryPath(), "-validate"); err != nil {
		t.Fatal(err)
	}
}

func TestRunCompatRejectsMalformedRegistry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"devices":[]} trailing`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runCompat(t, "-registry", path, "-validate"); err == nil {
		t.Fatal("accepted trailing registry data")
	}
}

func TestRunCompatFindsKnownDevice(t *testing.T) {
	raw, err := os.ReadFile(registryPath())
	if err != nil {
		t.Fatal(err)
	}
	var reg compat.Registry
	if err = json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	if len(reg.Devices) == 0 {
		t.Fatal("registry fixture has no devices")
	}
	d := reg.Devices[0]
	args := []string{
		"-registry", registryPath(),
		"-manufacturer", d.Manufacturer,
		"-model", d.Model,
		"-revision", d.Revision,
		"-firmware", d.Firmware,
		"-region", d.Region,
		"-isp-customization", d.ISPCustomization,
	}
	if err := runCompat(t, args...); err != nil {
		t.Fatal(err)
	}
}

func TestRunCompatReportsUnknownDevice(t *testing.T) {
	args := []string{
		"-registry", registryPath(),
		"-manufacturer", "Unknown",
		"-model", "Unknown",
		"-revision", "unknown",
		"-firmware", "unknown",
		"-region", "global",
		"-isp-customization", "none",
	}
	if err := runCompat(t, args...); err != nil {
		t.Fatal(err)
	}
}
