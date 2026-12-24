// Package discovery implements read-only multi-adapter router discovery,
// per-field provenance tracking, confidence scoring, and conflict detection.
package discovery

import (
	"errors"
	"net/netip"
	"strings"
	"time"
)

// Confidence expresses evidentiary certainty for an individual field or identity.
type Confidence string

const (
	ConfidenceVerified    Confidence = "VERIFIED"
	ConfidenceHigh        Confidence = "HIGH_CONFIDENCE"
	ConfidencePartial     Confidence = "PARTIAL"
	ConfidenceUnknown     Confidence = "UNKNOWN"
	ConfidenceConflicting Confidence = "CONFLICTING"
)

// ObservedField captures one discovered attribute together with provenance.
type ObservedField struct {
	Value          string     `json:"value,omitempty"`
	Method         string     `json:"method,omitempty"`
	EvidenceSource string     `json:"evidence_source,omitempty"`
	Confidence     Confidence `json:"confidence"`
	Timestamp      time.Time  `json:"timestamp,omitempty"`
	Verified       bool       `json:"verified"`
}

// FieldSet holds the 23+ required router identification attributes.
type FieldSet struct {
	Manufacturer           ObservedField `json:"manufacturer"`
	ProductModel           ObservedField `json:"product_model"`
	HardwareRevision       ObservedField `json:"hardware_revision"`
	BoardID                ObservedField `json:"board_id"`
	CPUArchitecture        ObservedField `json:"cpu_architecture"`
	CPUModel               ObservedField `json:"cpu_model"`
	ABI                    ObservedField `json:"abi"`
	OperatingSystem        ObservedField `json:"operating_system"`
	FirmwareName           ObservedField `json:"firmware_name"`
	FirmwareVersion        ObservedField `json:"firmware_version"`
	FirmwareBuild          ObservedField `json:"firmware_build"`
	KernelVersion          ObservedField `json:"kernel_version"`
	BootloaderInfo         ObservedField `json:"bootloader_info"`
	AvailableStorage       ObservedField `json:"available_storage"`
	AvailableRAM           ObservedField `json:"available_ram"`
	PackageManager         ObservedField `json:"package_manager"`
	PackageFormats         ObservedField `json:"package_formats"`
	InitSystem             ObservedField `json:"init_system"`
	ExecutionPrivileges    ObservedField `json:"execution_privileges"`
	SecureBootRestrictions ObservedField `json:"secure_boot_restrictions"`
	FirewallBackend        ObservedField `json:"firewall_backend"`
	NetworkingCapabilities ObservedField `json:"networking_capabilities"`
	Interfaces             ObservedField `json:"interfaces"`
	InstalledServices      ObservedField `json:"installed_services"`
	Region                 ObservedField `json:"region"`
	ISPCustomization       ObservedField `json:"isp_customization"`
}

// Observation records the raw structured evidence produced by one discovery adapter.
type Observation struct {
	Method                  string    `json:"method"`
	Source                  string    `json:"source"`
	CollectedAt             time.Time `json:"collected_at"`
	Fields                  FieldSet  `json:"fields"`
	AvailableStorageBytes   uint64    `json:"available_storage_bytes,omitempty"`
	AvailableRAMBytes       uint64    `json:"available_ram_bytes,omitempty"`
	InstalledPackageFormats []string  `json:"installed_package_formats,omitempty"`
	NetworkingCapabilities  []string  `json:"networking_capabilities,omitempty"`
	Interfaces              []string  `json:"interfaces,omitempty"`
	InstalledServices       []string  `json:"installed_services,omitempty"`
	Notes                   []string  `json:"notes,omitempty"`
}

// FieldConflict records a disagreement across two independent discovery methods.
type FieldConflict struct {
	Field    string   `json:"field"`
	Values   []string `json:"values"`
	Methods  []string `json:"methods"`
	Severity string   `json:"severity"`
}

// AggregatedIdentity is the merged, conflict-checked device identity output.
type AggregatedIdentity struct {
	TargetAddress           string          `json:"target_address,omitempty"`
	OverallConfidence       Confidence      `json:"overall_confidence"`
	Fields                  FieldSet        `json:"fields"`
	AvailableStorageBytes   uint64          `json:"available_storage_bytes,omitempty"`
	AvailableRAMBytes       uint64          `json:"available_ram_bytes,omitempty"`
	InstalledPackageFormats []string        `json:"installed_package_formats,omitempty"`
	NetworkingCapabilities  []string        `json:"networking_capabilities,omitempty"`
	Interfaces              []string        `json:"interfaces,omitempty"`
	InstalledServices       []string        `json:"installed_services,omitempty"`
	Conflicts               []FieldConflict `json:"conflicts,omitempty"`
	MissingRequired         []string        `json:"missing_required,omitempty"`
	Observations            []Observation   `json:"observations"`
	AggregatedAt            time.Time       `json:"aggregated_at"`
}

// ValidatePrivateAddress ensures discovery never targets public, loopback, or multicast IPs.
func ValidatePrivateAddress(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, errors.New("invalid IP address")
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return netip.Addr{}, errors.New("address must be a unicast private or link-local IP")
	}
	if addr.Is4() {
		if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
			return addr, nil
		}
		return netip.Addr{}, errors.New("IPv4 address must be RFC1918 private or 169.254/16 link-local")
	}
	if addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return addr, nil
	}
	return netip.Addr{}, errors.New("IPv6 address must be ULA or link-local")
}

func unknownField() ObservedField {
	return ObservedField{Confidence: ConfidenceUnknown}
}

func initUnknownFields(fs *FieldSet) {
	fs.Manufacturer = unknownField()
	fs.ProductModel = unknownField()
	fs.HardwareRevision = unknownField()
	fs.BoardID = unknownField()
	fs.CPUArchitecture = unknownField()
	fs.CPUModel = unknownField()
	fs.ABI = unknownField()
	fs.OperatingSystem = unknownField()
	fs.FirmwareName = unknownField()
	fs.FirmwareVersion = unknownField()
	fs.FirmwareBuild = unknownField()
	fs.KernelVersion = unknownField()
	fs.BootloaderInfo = unknownField()
	fs.AvailableStorage = unknownField()
	fs.AvailableRAM = unknownField()
	fs.PackageManager = unknownField()
	fs.PackageFormats = unknownField()
	fs.InitSystem = unknownField()
	fs.ExecutionPrivileges = unknownField()
	fs.SecureBootRestrictions = unknownField()
	fs.FirewallBackend = unknownField()
	fs.NetworkingCapabilities = unknownField()
	fs.Interfaces = unknownField()
	fs.InstalledServices = unknownField()
	fs.Region = unknownField()
	fs.ISPCustomization = unknownField()
}
