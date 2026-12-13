package compat

import "testing"

func completeObservations() []Observation {
	return []Observation{
		{Field: FieldManufacturer, Value: "Example Networks", Source: "upnp-device-description", Confidence: ConfidenceCorroborated},
		{Field: FieldModel, Value: "AX-1000", Source: "upnp-device-description", Confidence: ConfidenceCorroborated},
		{Field: FieldRevision, Value: "R2", Source: "authenticated-local-api", Confidence: ConfidenceAuthenticated},
		{Field: FieldFirmware, Value: "1.2.3", Source: "authenticated-local-api", Confidence: ConfidenceAuthenticated},
		{Field: FieldRegion, Value: "EU", Source: "authenticated-local-api", Confidence: ConfidenceAuthenticated},
		{Field: FieldISPCustomization, Value: "none", Source: "authenticated-local-api", Confidence: ConfidenceAuthenticated},
	}
}

func exactDevice(evidence []Evidence) Device {
	return Device{
		Manufacturer: "Example Networks", Model: "AX-1000", Revision: "R2", Firmware: "1.2.3",
		Region: "EU", ISPCustomization: "none", Evidence: evidence,
	}
}

func TestResolveIdentityRequiresAllExactFields(t *testing.T) {
	observations := completeObservations()
	observations = append(observations, observations[1])
	got, err := ResolveIdentity(observations)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Key.Validate(); err != nil {
		t.Fatalf("complete exact key rejected: %v", err)
	}
	if len(got.Missing) != 0 || len(got.Conflicts) != 0 {
		t.Fatalf("unexpected unresolved fields: %+v", got)
	}

	got, err = ResolveIdentity(observations[:4])
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Missing) != 2 || got.Key.Region != "" || got.Key.ISPCustomization != "" {
		t.Fatalf("unknown values were guessed: %+v", got)
	}
}

func TestResolveIdentityRejectsConflictingClaims(t *testing.T) {
	observations := completeObservations()
	observations = append(observations, Observation{
		Field: FieldModel, Value: "AX-1000-ISP", Source: "ssdp-device-description", Confidence: ConfidenceHint,
	})
	got, err := ResolveIdentity(observations)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Conflicts) != 1 || got.Conflicts[0] != FieldModel {
		t.Fatalf("model disagreement was not flagged: %+v", got.Conflicts)
	}
}

func TestResolveIdentityRejectsMalformedSignals(t *testing.T) {
	cases := []Observation{
		{Field: FieldModel, Value: " AX-1000", Source: "upnp", Confidence: ConfidenceHint},
		{Field: "serial_number", Value: "abc", Source: "upnp", Confidence: ConfidenceHint},
		{Field: FieldModel, Value: "AX-1000", Source: "upnp", Confidence: 99},
	}
	for _, observation := range cases {
		if _, err := ResolveIdentity([]Observation{observation}); err == nil {
			t.Fatalf("accepted malformed observation: %+v", observation)
		}
	}
}

func TestAssessIdentityRequiresExactSupportedProfileAndEvidence(t *testing.T) {
	registry := Registry{Version: 1, Devices: []Device{exactDevice([]Evidence{
		{Level: Discoverable, Source: "manufacturer manual", Kind: "primary-documentation", Date: "2026-01-01", Notes: "device identifiers documented"},
	})}}
	resolution, err := ResolveIdentity(completeObservations())
	if err != nil {
		t.Fatal(err)
	}
	decision, err := registry.AssessIdentity(resolution)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != "identified_installability_unverified" || decision.EligibleForSetupReview {
		t.Fatalf("insufficient evidence allowed setup: %+v", decision)
	}

	registry.Devices[0].Evidence = append(registry.Devices[0].Evidence, Evidence{
		Level: Installable, Source: "vendor package guide", Kind: "primary-documentation", Date: "2026-01-02", Notes: "supported installation method documented",
	})
	decision, err = registry.AssessIdentity(resolution)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != "eligible_for_owner_setup_review" || !decision.EligibleForSetupReview || !decision.RequiresOwnerAuthorization {
		t.Fatalf("expected owner-reviewed setup eligibility: %+v", decision)
	}
}

func TestAssessIdentityNeverOffersAmbiguousOrUnknownRouter(t *testing.T) {
	observations := completeObservations()
	observations = append(observations, Observation{Field: FieldModel, Value: "other-model", Source: "another-adapter", Confidence: ConfidenceAuthenticated})
	resolution, err := ResolveIdentity(observations)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := (Registry{Version: 1}).AssessIdentity(resolution)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != "ambiguous_identity" || decision.EligibleForSetupReview {
		t.Fatalf("ambiguous router was accepted: %+v", decision)
	}

	resolution, err = ResolveIdentity(completeObservations())
	if err != nil {
		t.Fatal(err)
	}
	decision, err = (Registry{Version: 1}).AssessIdentity(resolution)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Status != "unsupported_exact_profile" || decision.EligibleForSetupReview {
		t.Fatalf("unregistered router was accepted: %+v", decision)
	}
}
