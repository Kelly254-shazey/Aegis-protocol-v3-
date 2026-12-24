package discovery

import (
	"strings"
	"time"
)

type fieldAccessor struct {
	name     string
	critical bool
	get      func(*FieldSet) ObservedField
	set      func(*FieldSet, ObservedField)
}

var accessors = []fieldAccessor{
	{"manufacturer", true, func(f *FieldSet) ObservedField { return f.Manufacturer }, func(f *FieldSet, v ObservedField) { f.Manufacturer = v }},
	{"product_model", true, func(f *FieldSet) ObservedField { return f.ProductModel }, func(f *FieldSet, v ObservedField) { f.ProductModel = v }},
	{"hardware_revision", true, func(f *FieldSet) ObservedField { return f.HardwareRevision }, func(f *FieldSet, v ObservedField) { f.HardwareRevision = v }},
	{"board_id", true, func(f *FieldSet) ObservedField { return f.BoardID }, func(f *FieldSet, v ObservedField) { f.BoardID = v }},
	{"cpu_architecture", true, func(f *FieldSet) ObservedField { return f.CPUArchitecture }, func(f *FieldSet, v ObservedField) { f.CPUArchitecture = v }},
	{"cpu_model", false, func(f *FieldSet) ObservedField { return f.CPUModel }, func(f *FieldSet, v ObservedField) { f.CPUModel = v }},
	{"abi", true, func(f *FieldSet) ObservedField { return f.ABI }, func(f *FieldSet, v ObservedField) { f.ABI = v }},
	{"operating_system", false, func(f *FieldSet) ObservedField { return f.OperatingSystem }, func(f *FieldSet, v ObservedField) { f.OperatingSystem = v }},
	{"firmware_name", true, func(f *FieldSet) ObservedField { return f.FirmwareName }, func(f *FieldSet, v ObservedField) { f.FirmwareName = v }},
	{"firmware_version", true, func(f *FieldSet) ObservedField { return f.FirmwareVersion }, func(f *FieldSet, v ObservedField) { f.FirmwareVersion = v }},
	{"firmware_build", false, func(f *FieldSet) ObservedField { return f.FirmwareBuild }, func(f *FieldSet, v ObservedField) { f.FirmwareBuild = v }},
	{"kernel_version", false, func(f *FieldSet) ObservedField { return f.KernelVersion }, func(f *FieldSet, v ObservedField) { f.KernelVersion = v }},
	{"bootloader_info", false, func(f *FieldSet) ObservedField { return f.BootloaderInfo }, func(f *FieldSet, v ObservedField) { f.BootloaderInfo = v }},
	{"available_storage", false, func(f *FieldSet) ObservedField { return f.AvailableStorage }, func(f *FieldSet, v ObservedField) { f.AvailableStorage = v }},
	{"available_ram", false, func(f *FieldSet) ObservedField { return f.AvailableRAM }, func(f *FieldSet, v ObservedField) { f.AvailableRAM = v }},
	{"package_manager", false, func(f *FieldSet) ObservedField { return f.PackageManager }, func(f *FieldSet, v ObservedField) { f.PackageManager = v }},
	{"package_formats", false, func(f *FieldSet) ObservedField { return f.PackageFormats }, func(f *FieldSet, v ObservedField) { f.PackageFormats = v }},
	{"init_system", false, func(f *FieldSet) ObservedField { return f.InitSystem }, func(f *FieldSet, v ObservedField) { f.InitSystem = v }},
	{"execution_privileges", false, func(f *FieldSet) ObservedField { return f.ExecutionPrivileges }, func(f *FieldSet, v ObservedField) { f.ExecutionPrivileges = v }},
	{"secure_boot_restrictions", false, func(f *FieldSet) ObservedField { return f.SecureBootRestrictions }, func(f *FieldSet, v ObservedField) { f.SecureBootRestrictions = v }},
	{"firewall_backend", false, func(f *FieldSet) ObservedField { return f.FirewallBackend }, func(f *FieldSet, v ObservedField) { f.FirewallBackend = v }},
	{"networking_capabilities", false, func(f *FieldSet) ObservedField { return f.NetworkingCapabilities }, func(f *FieldSet, v ObservedField) { f.NetworkingCapabilities = v }},
	{"interfaces", false, func(f *FieldSet) ObservedField { return f.Interfaces }, func(f *FieldSet, v ObservedField) { f.Interfaces = v }},
	{"installed_services", false, func(f *FieldSet) ObservedField { return f.InstalledServices }, func(f *FieldSet, v ObservedField) { f.InstalledServices = v }},
	{"region", false, func(f *FieldSet) ObservedField { return f.Region }, func(f *FieldSet, v ObservedField) { f.Region = v }},
	{"isp_customization", false, func(f *FieldSet) ObservedField { return f.ISPCustomization }, func(f *FieldSet, v ObservedField) { f.ISPCustomization = v }},
}

// Aggregate merges multi-adapter observations into one provenance-rich identity,
// explicitly detecting conflicts and never inventing missing values.
func Aggregate(observations []Observation) AggregatedIdentity {
	res := AggregatedIdentity{
		OverallConfidence: ConfidenceUnknown,
		Observations:      append([]Observation(nil), observations...),
		AggregatedAt:      time.Now().UTC(),
	}
	initUnknownFields(&res.Fields)
	if len(observations) == 0 {
		res.MissingRequired = missingFields(&res.Fields)
		return res
	}
	res.TargetAddress = observations[0].Source

	for _, acc := range accessors {
		var collected []ObservedField
		for i := range observations {
			f := acc.get(&observations[i].Fields)
			if strings.TrimSpace(f.Value) != "" && f.Confidence != ConfidenceUnknown {
				collected = append(collected, f)
			}
		}
		if len(collected) == 0 {
			continue
		}
		merged, conflict := mergeField(acc.name, acc.critical, collected)
		acc.set(&res.Fields, merged)
		if conflict != nil {
			res.Conflicts = append(res.Conflicts, *conflict)
		}
	}

	// Merge structured numeric/slice indicators conservatively from latest verified or populated observation.
	for _, obs := range observations {
		if obs.AvailableRAMBytes > 0 {
			res.AvailableRAMBytes = obs.AvailableRAMBytes
		}
		if obs.AvailableStorageBytes > 0 {
			res.AvailableStorageBytes = obs.AvailableStorageBytes
		}
		res.InstalledPackageFormats = mergeUnique(res.InstalledPackageFormats, obs.InstalledPackageFormats)
		res.NetworkingCapabilities = mergeUnique(res.NetworkingCapabilities, obs.NetworkingCapabilities)
		res.Interfaces = mergeUnique(res.Interfaces, obs.Interfaces)
		res.InstalledServices = mergeUnique(res.InstalledServices, obs.InstalledServices)
	}

	res.MissingRequired = missingFields(&res.Fields)
	res.OverallConfidence = computeOverallConfidence(&res.Fields, res.Conflicts, res.MissingRequired)
	return res
}

func mergeField(name string, critical bool, values []ObservedField) (ObservedField, *FieldConflict) {
	first := values[0]
	canonical := strings.ToLower(strings.TrimSpace(first.Value))
	distinct := []string{first.Value}
	methods := []string{first.Method}
	seenVal := map[string]bool{canonical: true}
	seenMethod := map[string]bool{first.Method: true}
	best := first

	for _, f := range values[1:] {
		norm := strings.ToLower(strings.TrimSpace(f.Value))
		if !seenVal[norm] {
			seenVal[norm] = true
			distinct = append(distinct, f.Value)
		}
		if !seenMethod[f.Method] {
			seenMethod[f.Method] = true
			methods = append(methods, f.Method)
		}
		if f.Verified && !best.Verified {
			best = f
		}
	}

	if len(seenVal) > 1 {
		sev := "warning"
		if critical {
			sev = "critical"
		}
		conflictField := ObservedField{
			Value:          best.Value,
			Method:         strings.Join(methods, ","),
			EvidenceSource: best.EvidenceSource,
			Confidence:     ConfidenceConflicting,
			Timestamp:      best.Timestamp,
			Verified:       false,
		}
		return conflictField, &FieldConflict{
			Field:    name,
			Values:   distinct,
			Methods:  methods,
			Severity: sev,
		}
	}

	if !best.Verified && len(seenMethod) >= 2 {
		best.Confidence = ConfidenceHigh
	}
	return best, nil
}

func computeOverallConfidence(fs *FieldSet, conflicts []FieldConflict, missing []string) Confidence {
	for _, c := range conflicts {
		if c.Severity == "critical" {
			return ConfidenceConflicting
		}
	}
	if fs.Manufacturer.Value == "" && fs.ProductModel.Value == "" && fs.FirmwareName.Value == "" {
		return ConfidenceUnknown
	}
	if len(missing) == 0 {
		if fs.Manufacturer.Verified && fs.ProductModel.Verified && fs.FirmwareVersion.Verified && fs.CPUArchitecture.Verified {
			return ConfidenceVerified
		}
		return ConfidenceHigh
	}
	return ConfidencePartial
}

func missingFields(fs *FieldSet) []string {
	checks := []struct {
		name string
		f    ObservedField
	}{
		{"manufacturer", fs.Manufacturer},
		{"product_model", fs.ProductModel},
		{"hardware_revision", fs.HardwareRevision},
		{"cpu_architecture", fs.CPUArchitecture},
		{"abi", fs.ABI},
		{"firmware_name", fs.FirmwareName},
		{"firmware_version", fs.FirmwareVersion},
		{"kernel_version", fs.KernelVersion},
		{"init_system", fs.InitSystem},
		{"available_storage", fs.AvailableStorage},
		{"available_ram", fs.AvailableRAM},
	}
	var out []string
	for _, c := range checks {
		if strings.TrimSpace(c.f.Value) == "" || c.f.Confidence == ConfidenceUnknown {
			out = append(out, c.name)
		}
	}
	return out
}

func mergeUnique(base, extra []string) []string {
	seen := make(map[string]bool, len(base))
	out := append([]string(nil), base...)
	for _, v := range base {
		seen[v] = true
	}
	for _, v := range extra {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
