package compat

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// IdentityField identifies a model attribute that must be known before an exact
// compatibility record can be selected. Discovery adapters are platform- or
// vendor-specific; an Observation preserves where each claim came from.
type IdentityField string

const (
	FieldManufacturer     IdentityField = "manufacturer"
	FieldModel            IdentityField = "model"
	FieldRevision         IdentityField = "revision"
	FieldFirmware         IdentityField = "firmware"
	FieldRegion           IdentityField = "region"
	FieldISPCustomization IdentityField = "isp_customization"
)

// Confidence describes the collection mechanism, not cryptographic proof that
// the router is honest. Even an authenticated local API can report false data.
type Confidence uint8

const (
	ConfidenceHint Confidence = iota + 1
	ConfidenceCorroborated
	ConfidenceAuthenticated
)

type Observation struct {
	Field      IdentityField `json:"field"`
	Value      string        `json:"value"`
	Source     string        `json:"source"`
	Confidence Confidence    `json:"confidence"`
}

type IdentityResolution struct {
	Key       Key             `json:"key"`
	Missing   []IdentityField `json:"missing,omitempty"`
	Conflicts []IdentityField `json:"conflicts,omitempty"`
	Evidence  []Observation   `json:"evidence"`
}

func validIdentityField(f IdentityField) bool {
	switch f {
	case FieldManufacturer, FieldModel, FieldRevision, FieldFirmware, FieldRegion, FieldISPCustomization:
		return true
	default:
		return false
	}
}

// ResolveIdentity aggregates signals from discovery adapters. It refuses to
// guess when sources disagree and leaves unknown fields empty; callers must
// collect more evidence rather than substituting wildcards or assumed values.
func ResolveIdentity(observations []Observation) (IdentityResolution, error) {
	if len(observations) > 256 {
		return IdentityResolution{}, errors.New("too many router identity observations")
	}
	result := IdentityResolution{Evidence: append([]Observation(nil), observations...)}
	values := make(map[IdentityField]map[string]struct{})
	for i, o := range observations {
		if !validIdentityField(o.Field) || strings.TrimSpace(o.Value) == "" || len(o.Value) > 256 || o.Value != strings.TrimSpace(o.Value) || strings.ContainsAny(o.Value, "\r\n\x00") || strings.TrimSpace(o.Source) == "" || len(o.Source) > 256 || o.Source != strings.TrimSpace(o.Source) || strings.ContainsAny(o.Source, "\r\n\x00") || o.Confidence < ConfidenceHint || o.Confidence > ConfidenceAuthenticated {
			return IdentityResolution{}, fmt.Errorf("observation %d: invalid identity signal", i)
		}
		if values[o.Field] == nil {
			values[o.Field] = make(map[string]struct{})
		}
		values[o.Field][o.Value] = struct{}{}
	}

	for _, field := range allIdentityFields {
		fieldValues := values[field]
		switch len(fieldValues) {
		case 0:
			result.Missing = append(result.Missing, field)
		case 1:
			for value := range fieldValues {
				setIdentityField(&result.Key, field, value)
			}
		default:
			result.Conflicts = append(result.Conflicts, field)
		}
	}
	return result, nil
}

var allIdentityFields = []IdentityField{
	FieldManufacturer,
	FieldModel,
	FieldRevision,
	FieldFirmware,
	FieldRegion,
	FieldISPCustomization,
}

func setIdentityField(k *Key, field IdentityField, value string) {
	switch field {
	case FieldManufacturer:
		k.Manufacturer = value
	case FieldModel:
		k.Model = value
	case FieldRevision:
		k.Revision = value
	case FieldFirmware:
		k.Firmware = value
	case FieldRegion:
		k.Region = value
	case FieldISPCustomization:
		k.ISPCustomization = value
	}
}

type CompatibilityAssessment struct {
	Status                     string          `json:"status"`
	Level                      Level           `json:"level"`
	EligibleForSetupReview     bool            `json:"eligible_for_setup_review"`
	RequiresOwnerAuthorization bool            `json:"requires_owner_authorization"`
	Missing                    []IdentityField `json:"missing,omitempty"`
	Conflicts                  []IdentityField `json:"conflicts,omitempty"`
	Device                     *Device         `json:"device,omitempty"`
}

// AssessIdentity maps discovered facts to an exact registry entry. It never
// installs software. Only an exact record with at least Installable evidence
// may be presented for an owner-reviewed setup flow; authorization, signature
// verification, and the actual installation are separate required steps.
func (r Registry) AssessIdentity(resolution IdentityResolution) (CompatibilityAssessment, error) {
	if err := r.Validate(); err != nil {
		return CompatibilityAssessment{}, err
	}
	decision := CompatibilityAssessment{RequiresOwnerAuthorization: true}
	if len(resolution.Conflicts) != 0 {
		decision.Status = "ambiguous_identity"
		decision.Conflicts = append([]IdentityField(nil), resolution.Conflicts...)
		sort.Slice(decision.Conflicts, func(i, j int) bool { return decision.Conflicts[i] < decision.Conflicts[j] })
		return decision, nil
	}
	if len(resolution.Missing) != 0 {
		decision.Status = "identity_incomplete"
		decision.Missing = append([]IdentityField(nil), resolution.Missing...)
		sort.Slice(decision.Missing, func(i, j int) bool { return decision.Missing[i] < decision.Missing[j] })
		return decision, nil
	}
	if err := resolution.Key.Validate(); err != nil {
		return CompatibilityAssessment{}, fmt.Errorf("resolved identity: %w", err)
	}
	device, ok := r.Find(resolution.Key)
	if !ok {
		decision.Status = "unsupported_exact_profile"
		return decision, nil
	}
	decision.Level = device.Assessment()
	if decision.Level < Installable {
		decision.Status = "identified_installability_unverified"
		return decision, nil
	}
	decision.Status = "eligible_for_owner_setup_review"
	decision.EligibleForSetupReview = true
	decision.Device = &device
	return decision, nil
}
