package compat

import "testing"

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
