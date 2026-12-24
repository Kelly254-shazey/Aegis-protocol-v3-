// Package compat models exact router configurations, provenance-backed evidence,
// and the authoritative 12-state compatibility decision engine.
// Registry entries are assertions unless backed by verified hardware evidence.
package compat

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Level measures progressive evidence depth for a registry profile.
type Level int

const (
	Unknown Level = iota
	Discoverable
	Installable
	Runnable
	NetworkingCapable
	EndToEndValidated
)

const (
	ApprovalUnapproved = "UNAPPROVED"
	ApprovalApproved   = "APPROVED"
	ApprovalBlocked    = "BLOCKED"
	ApprovalDeprecated = "DEPRECATED"
)

// Evidence records provenance for one compatibility claim.
type Evidence struct {
	Level            Level  `json:"level"`
	Source           string `json:"source"`
	Kind             string `json:"kind"`
	Date             string `json:"date"`
	Notes            string `json:"notes"`
	VerifiedHardware bool   `json:"verified_hardware,omitempty"`
}

// Device defines an exact hardware/firmware compatibility profile.
type Device struct {
	Manufacturer            string     `json:"manufacturer"`
	Family                  string     `json:"family"`
	Model                   string     `json:"model"`
	Revision                string     `json:"revision"`
	Firmware                string     `json:"firmware"`
	FirmwareFamily          string     `json:"firmware_family,omitempty"`
	FirmwareVersionRange    string     `json:"firmware_version_range,omitempty"`
	Region                  string     `json:"region"`
	ISPCustomization        string     `json:"isp_customization"`
	Architecture            string     `json:"architecture"`
	ABIRequirements         string     `json:"abi_requirements,omitempty"`
	KernelRequirements      string     `json:"kernel_requirements,omitempty"`
	RAMBytes                uint64     `json:"ram_bytes"`
	FlashBytes              uint64     `json:"flash_bytes"`
	MinRAMBytes             uint64     `json:"min_ram_bytes,omitempty"`
	MinStorageBytes         uint64     `json:"min_storage_bytes,omitempty"`
	PackageSupport          string     `json:"package_support"`
	PackageFormat           string     `json:"package_format,omitempty"`
	ContainerSupport        string     `json:"container_support"`
	InstallMethod           string     `json:"install_method"`
	RequiredPrivileges      string     `json:"required_privileges,omitempty"`
	RequiredSystemLibraries []string   `json:"required_system_libraries,omitempty"`
	StartupMechanism        string     `json:"startup_mechanism,omitempty"`
	NetworkingCapabilities  []string   `json:"networking_capabilities,omitempty"`
	NetworkPrivileges       string     `json:"network_privileges"`
	AgentVersion            string     `json:"agent_version,omitempty"`
	Recovery                string     `json:"recovery"`
	RecoveryMethod          string     `json:"recovery_method,omitempty"`
	Instructions            string     `json:"instructions"`
	ValidationResults       []string   `json:"validation_results,omitempty"`
	KnownLimitations        []string   `json:"known_limitations,omitempty"`
	SecurityRestrictions    []string   `json:"security_restrictions,omitempty"`
	EvidenceReferences      []string   `json:"evidence_references,omitempty"`
	ApprovalStatus          string     `json:"approval_status,omitempty"`
	LastValidationDate      string     `json:"last_validation_date,omitempty"`
	RegistryVersion         int        `json:"registry_version,omitempty"`
	Evidence                []Evidence `json:"evidence"`
}

// Registry holds versioned, exact compatibility profiles.
type Registry struct {
	Version         int      `json:"version"`
	RegistryVersion string   `json:"registry_version,omitempty"`
	Devices         []Device `json:"devices"`
}

// Key uniquely identifies an exact router hardware/firmware/region variant.
type Key struct {
	Manufacturer, Model, Revision, Firmware, Region, ISPCustomization string
}

// Key returns the exact 6-tuple lookup key for this device profile.
func (d Device) Key() Key {
	return Key{d.Manufacturer, d.Model, d.Revision, d.Firmware, d.Region, d.ISPCustomization}
}

func nonempty(s string) bool {
	return strings.TrimSpace(s) != "" && s == strings.TrimSpace(s) && s != "*"
}

// Validate checks that all six exact identity fields are present without wildcards.
func (k Key) Validate() error {
	for _, s := range []string{k.Manufacturer, k.Model, k.Revision, k.Firmware, k.Region, k.ISPCustomization} {
		if !nonempty(s) {
			return errors.New("all exact identity fields are required; use explicit 'none' for no ISP customization")
		}
	}
	return nil
}

// EffectiveMinRAM returns the required minimum RAM bytes.
func (d Device) EffectiveMinRAM() uint64 {
	if d.MinRAMBytes > 0 {
		return d.MinRAMBytes
	}
	return d.RAMBytes
}

// EffectiveMinStorage returns the required minimum storage bytes.
func (d Device) EffectiveMinStorage() uint64 {
	if d.MinStorageBytes > 0 {
		return d.MinStorageBytes
	}
	return d.FlashBytes
}

// EffectiveApproval returns the device approval state, defaulting to UNAPPROVED.
func (d Device) EffectiveApproval() string {
	if d.ApprovalStatus == "" {
		return ApprovalUnapproved
	}
	return d.ApprovalStatus
}

// Validate ensures the registry schema, keys, approval states, and evidence provenance are sound.
func (r Registry) Validate() error {
	if r.Version != 1 && r.Version != 2 {
		return errors.New("unsupported registry version")
	}
	seen := map[Key]bool{}
	for i, d := range r.Devices {
		if err := d.Key().Validate(); err != nil {
			return fmt.Errorf("device %d: %w", i, err)
		}
		if seen[d.Key()] {
			return fmt.Errorf("device %d: duplicate exact key", i)
		}
		seen[d.Key()] = true
		switch d.ApprovalStatus {
		case "", ApprovalUnapproved, ApprovalApproved, ApprovalBlocked, ApprovalDeprecated:
		default:
			return fmt.Errorf("device %d: unrecognized approval status %q", i, d.ApprovalStatus)
		}
		if d.LastValidationDate != "" {
			if _, err := time.Parse("2006-01-02", d.LastValidationDate); err != nil {
				return fmt.Errorf("device %d: invalid last_validation_date", i)
			}
		}
		for _, e := range d.Evidence {
			if e.Level < Discoverable || e.Level > EndToEndValidated || !nonempty(e.Source) || !nonempty(e.Kind) || !nonempty(e.Notes) {
				return fmt.Errorf("device %d: invalid evidence", i)
			}
			if _, err := time.Parse("2006-01-02", e.Date); err != nil {
				return fmt.Errorf("device %d: invalid evidence date", i)
			}
			switch e.Kind {
			case "primary-documentation", "manufacturer-documentation", "firmware-documentation", "official-firmware-source", "verified-hardware-spec":
			case "community-documentation", "experimental-finding":
				if e.Level >= Installable {
					return fmt.Errorf("device %d: %s cannot establish level %d", i, e.Kind, e.Level)
				}
			case "lab-test", "install-test", "runtime-test", "recovery-test", "networking-regression-test":
			case "hardware-test":
			default:
				return fmt.Errorf("device %d: unrecognized evidence kind", i)
			}
			if e.Level == EndToEndValidated && e.Kind != "hardware-test" {
				return fmt.Errorf("device %d: end-to-end evidence requires hardware-test", i)
			}
		}
	}
	return nil
}

// Assessment returns the highest consecutive evidence level recorded for this profile.
// It does not verify truth of external assertions or authorize flashing/installation.
func (d Device) Assessment() Level {
	l := Unknown
	for n := Discoverable; n <= EndToEndValidated; n++ {
		found := false
		for _, e := range d.Evidence {
			if e.Level == n {
				found = true
				break
			}
		}
		if !found {
			break
		}
		l = n
	}
	return l
}

// Find looks up an exact 6-tuple match in the registry.
func (r Registry) Find(k Key) (Device, bool) {
	for _, d := range r.Devices {
		if d.Key() == k {
			return d, true
		}
	}
	return Device{}, false
}
