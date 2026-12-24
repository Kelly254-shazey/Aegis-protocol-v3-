package discovery

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func isUnavailable(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "" || s == "unavailable" || s == "unknown" || s == "missing" || s == "none"
}

func cleanQuote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}

// ParseOpenWrtPreflight converts read-only preflight output into a structured
// observation. Unavailable or missing indicators remain ConfidenceUnknown.
func ParseOpenWrtPreflight(raw string, source string, now time.Time) (Observation, error) {
	if strings.TrimSpace(raw) == "" {
		return Observation{}, errors.New("empty preflight output")
	}
	if len(raw) > 128*1024 {
		return Observation{}, errors.New("preflight output exceeds size limit")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	obs := Observation{
		Method:      "ssh-preflight",
		Source:      source,
		CollectedAt: now.UTC(),
	}
	initUnknownFields(&obs.Fields)

	makeVerified := func(val, ev string) ObservedField {
		val = strings.TrimSpace(val)
		if isUnavailable(val) {
			return unknownField()
		}
		return ObservedField{
			Value:          val,
			Method:         "ssh-preflight",
			EvidenceSource: ev,
			Confidence:     ConfidenceVerified,
			Timestamp:      obs.CollectedAt,
			Verified:       true,
		}
	}

	var netCaps []string
	var distID, distDesc string
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "==") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "Manufacturer:"):
			obs.Fields.Manufacturer = makeVerified(strings.TrimPrefix(line, "Manufacturer:"), "preflight:manufacturer")
		case strings.HasPrefix(line, "Board ID:"):
			obs.Fields.BoardID = makeVerified(strings.TrimPrefix(line, "Board ID:"), "/tmp/sysinfo/board_name")
		case strings.HasPrefix(line, "Model:"):
			obs.Fields.ProductModel = makeVerified(strings.TrimPrefix(line, "Model:"), "/tmp/sysinfo/model")
		case strings.HasPrefix(line, "Hardware revision:"):
			obs.Fields.HardwareRevision = makeVerified(strings.TrimPrefix(line, "Hardware revision:"), "preflight:hardware_revision")
		case strings.HasPrefix(line, "DISTRIB_ID="):
			distID = cleanQuote(strings.TrimPrefix(line, "DISTRIB_ID="))
			obs.Fields.FirmwareName = makeVerified(distID, "/etc/openwrt_release:DISTRIB_ID")
			obs.Fields.OperatingSystem = makeVerified("Linux/"+distID, "/etc/openwrt_release")
		case strings.HasPrefix(line, "DISTRIB_RELEASE="):
			obs.Fields.FirmwareVersion = makeVerified(cleanQuote(strings.TrimPrefix(line, "DISTRIB_RELEASE=")), "/etc/openwrt_release:DISTRIB_RELEASE")
		case strings.HasPrefix(line, "DISTRIB_DESCRIPTION="):
			distDesc = cleanQuote(strings.TrimPrefix(line, "DISTRIB_DESCRIPTION="))
			if parts := strings.Fields(distDesc); len(parts) > 0 {
				obs.Fields.FirmwareBuild = makeVerified(parts[len(parts)-1], "/etc/openwrt_release:DISTRIB_DESCRIPTION")
			}
		case strings.HasPrefix(line, "DISTRIB_ARCH="):
			obs.Fields.CPUArchitecture = makeVerified(cleanQuote(strings.TrimPrefix(line, "DISTRIB_ARCH=")), "/etc/openwrt_release:DISTRIB_ARCH")
		case strings.HasPrefix(line, "Kernel architecture:"):
			if obs.Fields.CPUArchitecture.Confidence == ConfidenceUnknown {
				obs.Fields.CPUArchitecture = makeVerified(strings.TrimPrefix(line, "Kernel architecture:"), "uname -m")
			}
		case strings.HasPrefix(line, "CPU model:"):
			obs.Fields.CPUModel = makeVerified(strings.TrimPrefix(line, "CPU model:"), "/proc/cpuinfo")
		case strings.HasPrefix(line, "Kernel:"):
			obs.Fields.KernelVersion = makeVerified(strings.TrimPrefix(line, "Kernel:"), "uname -r")
			if obs.Fields.OperatingSystem.Confidence == ConfidenceUnknown {
				obs.Fields.OperatingSystem = makeVerified("Linux", "uname -r")
			}
		case strings.HasPrefix(line, "Bootloader:"):
			obs.Fields.BootloaderInfo = makeVerified(strings.TrimPrefix(line, "Bootloader:"), "preflight:bootloader")
		case strings.HasPrefix(line, "ABI:"):
			obs.Fields.ABI = makeVerified(strings.TrimPrefix(line, "ABI:"), "preflight:abi")
		case strings.HasPrefix(line, "Package manager:"):
			obs.Fields.PackageManager = makeVerified(strings.TrimPrefix(line, "Package manager:"), "command -v apk/opkg")
		case strings.HasPrefix(line, "Package formats:"):
			rawFmt := strings.TrimSpace(strings.TrimPrefix(line, "Package formats:"))
			if !isUnavailable(rawFmt) {
				obs.InstalledPackageFormats = strings.Fields(rawFmt)
				obs.Fields.PackageFormats = makeVerified(strings.Join(obs.InstalledPackageFormats, ","), "preflight:package_formats")
			}
		case strings.HasPrefix(line, "Init system:"):
			obs.Fields.InitSystem = makeVerified(strings.TrimPrefix(line, "Init system:"), "preflight:init")
		case strings.HasPrefix(line, "Execution privileges:"):
			obs.Fields.ExecutionPrivileges = makeVerified(strings.TrimPrefix(line, "Execution privileges:"), "id")
		case strings.HasPrefix(line, "Secure boot:"):
			obs.Fields.SecureBootRestrictions = makeVerified(strings.TrimPrefix(line, "Secure boot:"), "preflight:secure_boot")
		case strings.HasPrefix(line, "Firewall backend:"):
			obs.Fields.FirewallBackend = makeVerified(strings.TrimPrefix(line, "Firewall backend:"), "preflight:firewall")
		case strings.HasPrefix(line, "Interfaces:"):
			rawIfs := strings.TrimSpace(strings.TrimPrefix(line, "Interfaces:"))
			if !isUnavailable(rawIfs) {
				obs.Interfaces = strings.Fields(rawIfs)
				obs.Fields.Interfaces = makeVerified(strings.Join(obs.Interfaces, ","), "preflight:interfaces")
			}
		case strings.HasPrefix(line, "Installed services:"):
			rawSvc := strings.TrimSpace(strings.TrimPrefix(line, "Installed services:"))
			if !isUnavailable(rawSvc) {
				obs.InstalledServices = strings.Fields(rawSvc)
				obs.Fields.InstalledServices = makeVerified(strings.Join(obs.InstalledServices, ","), "preflight:services")
			}
		case strings.HasPrefix(line, "TUN device node:"):
			if strings.Contains(line, "present") {
				netCaps = append(netCaps, "tun")
			}
		case strings.HasPrefix(line, "IPv4 forwarding:"):
			if strings.TrimSpace(strings.TrimPrefix(line, "IPv4 forwarding:")) == "1" {
				netCaps = append(netCaps, "ipv4-forward")
			}
		case strings.HasPrefix(line, "IPv6 forwarding:"):
			if strings.TrimSpace(strings.TrimPrefix(line, "IPv6 forwarding:")) == "1" {
				netCaps = append(netCaps, "ipv6-forward")
			}
		case strings.HasPrefix(line, "nft:"):
			if strings.Contains(line, "available") {
				netCaps = append(netCaps, "nftables")
				if obs.Fields.FirewallBackend.Confidence == ConfidenceUnknown {
					obs.Fields.FirewallBackend = makeVerified("nftables", "command -v nft")
				}
			}
		case strings.HasPrefix(line, "fw4:"):
			if strings.Contains(line, "available") {
				netCaps = append(netCaps, "fw4")
			}
		case strings.HasPrefix(line, "MemAvailable:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					obs.AvailableRAMBytes = kb * 1024
					obs.Fields.AvailableRAM = makeVerified(fmt.Sprintf("%d", obs.AvailableRAMBytes), "/proc/meminfo:MemAvailable")
				}
			}
		case strings.HasPrefix(line, "MemTotal:") && obs.AvailableRAMBytes == 0:
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					obs.AvailableRAMBytes = kb * 1024
					obs.Fields.AvailableRAM = makeVerified(fmt.Sprintf("%d", obs.AvailableRAMBytes), "/proc/meminfo:MemTotal")
				}
			}
		default:
			if strings.HasSuffix(line, " /overlay") || strings.HasSuffix(line, " /") {
				fields := strings.Fields(line)
				// df -Pk columns: Filesystem 1024-blocks Used Available Capacity Mounted-on
				if len(fields) == 6 {
					if kb, err := strconv.ParseUint(fields[3], 10, 64); err == nil {
						if strings.HasSuffix(line, " /overlay") || obs.AvailableStorageBytes == 0 {
							obs.AvailableStorageBytes = kb * 1024
							obs.Fields.AvailableStorage = makeVerified(fmt.Sprintf("%d", obs.AvailableStorageBytes), "df -Pk:"+fields[5])
						}
					}
				}
			}
		}
	}

	if obs.Fields.Manufacturer.Confidence == ConfidenceUnknown && obs.Fields.ProductModel.Confidence == ConfidenceVerified {
		if first, _, ok := strings.Cut(obs.Fields.ProductModel.Value, " "); ok && !isUnavailable(first) {
			obs.Fields.Manufacturer = ObservedField{
				Value:          first,
				Method:         "ssh-preflight",
				EvidenceSource: "/tmp/sysinfo/model(prefix)",
				Confidence:     ConfidencePartial,
				Timestamp:      obs.CollectedAt,
				Verified:       false,
			}
		}
	}
	if len(netCaps) > 0 {
		obs.NetworkingCapabilities = netCaps
		obs.Fields.NetworkingCapabilities = makeVerified(strings.Join(netCaps, ","), "preflight:capabilities")
	}
	return obs, nil
}
