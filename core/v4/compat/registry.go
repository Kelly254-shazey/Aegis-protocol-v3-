// Package compat models exact router configurations and evidence. Registry
// entries are assertions, not verified device identity or permission to flash.
package compat

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type Level int

const (
	Unknown Level = iota
	Discoverable
	Installable
	Runnable
	NetworkingCapable
	EndToEndValidated
)

type Evidence struct {
	Level  Level  `json:"level"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Date   string `json:"date"`
	Notes  string `json:"notes"`
}
type Device struct {
	Manufacturer      string     `json:"manufacturer"`
	Family            string     `json:"family"`
	Model             string     `json:"model"`
	Revision          string     `json:"revision"`
	Firmware          string     `json:"firmware"`
	Region            string     `json:"region"`
	ISPCustomization  string     `json:"isp_customization"`
	Architecture      string     `json:"architecture"`
	RAMBytes          uint64     `json:"ram_bytes"`
	FlashBytes        uint64     `json:"flash_bytes"`
	PackageSupport    string     `json:"package_support"`
	ContainerSupport  string     `json:"container_support"`
	InstallMethod     string     `json:"install_method"`
	NetworkPrivileges string     `json:"network_privileges"`
	Recovery          string     `json:"recovery"`
	Instructions      string     `json:"instructions"`
	Evidence          []Evidence `json:"evidence"`
}
type Registry struct {
	Version int      `json:"version"`
	Devices []Device `json:"devices"`
}
type Key struct{ Manufacturer, Model, Revision, Firmware, Region, ISPCustomization string }

func (d Device) Key() Key {
	return Key{d.Manufacturer, d.Model, d.Revision, d.Firmware, d.Region, d.ISPCustomization}
}
func nonempty(s string) bool {
	return strings.TrimSpace(s) != "" && s == strings.TrimSpace(s) && s != "*"
}
func (k Key) Validate() error {
	for _, s := range []string{k.Manufacturer, k.Model, k.Revision, k.Firmware, k.Region, k.ISPCustomization} {
		if !nonempty(s) {
			return errors.New("all exact identity fields are required; use explicit 'none' for no ISP customization")
		}
	}
	return nil
}
func (r Registry) Validate() error {
	if r.Version != 1 {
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
		for _, e := range d.Evidence {
			if e.Level < Discoverable || e.Level > EndToEndValidated || !nonempty(e.Source) || !nonempty(e.Kind) || !nonempty(e.Notes) {
				return fmt.Errorf("device %d: invalid evidence", i)
			}
			if _, err := time.Parse("2006-01-02", e.Date); err != nil {
				return fmt.Errorf("device %d: invalid evidence date", i)
			}
			switch e.Kind {
			case "primary-documentation", "lab-test", "hardware-test":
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

// Assessment only returns the highest consecutive level with evidence. It does
// not check the truth of evidence or whether an image is safe to install.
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
func (r Registry) Find(k Key) (Device, bool) {
	for _, d := range r.Devices {
		if d.Key() == k {
			return d, true
		}
	}
	return Device{}, false
}
