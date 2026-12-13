package compat

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAssessment(t *testing.T) {
	d := Device{Manufacturer: "example", Model: "example", Revision: "1", Firmware: "1", Region: "KE", ISPCustomization: "none"}
	d.Evidence = []Evidence{{Level: Discoverable, Kind: "primary-documentation", Source: "doc", Date: "2026-01-01", Notes: "discovery"}, {Level: EndToEndValidated, Kind: "hardware-test", Source: "report", Date: "2026-01-01", Notes: "test"}}
	r := Registry{Version: 1, Devices: []Device{d}}
	if e := r.Validate(); e != nil {
		t.Fatal(e)
	}
	if d.Assessment() != Discoverable {
		t.Fatal("skipped missing evidence levels")
	}
	d.Evidence[1].Kind = "lab-test"
	r.Devices[0] = d
	if r.Validate() == nil {
		t.Fatal("accepted lab test as hardware")
	}
}

func TestRepositoryRegistryIsValidAndHonest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compatibility", "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r Registry
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(r.Devices) == 0 {
		t.Fatal("expected candidate profiles in repository registry")
	}
	for _, dev := range r.Devices {
		if dev.Assessment() >= Installable {
			t.Fatalf("unverified candidate profile %+v should not claim Installable+", dev.Key())
		}
	}
}
