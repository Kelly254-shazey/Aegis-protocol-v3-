package compat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// HardwareSpecs captures authenticated device capability measurements needed
// before package staging or installation.
type HardwareSpecs struct {
	Architecture   string `json:"architecture"`
	RAMBytes       uint64 `json:"ram_bytes"`
	FlashFreeBytes uint64 `json:"flash_free_bytes"`
	PackageManager string `json:"package_manager"`
}

// CommandRunner executes a read-only inspection command over an owner-authorized
// channel (e.g., SSH or authenticated router management session).
type CommandRunner interface {
	Run(ctx context.Context, command string) ([]byte, error)
}

// InspectOpenWrt collects exact OpenWrt identity and hardware capacity signals
// over an owner-authorized CommandRunner.
func InspectOpenWrt(ctx context.Context, runner CommandRunner, sourceLabel string) ([]Observation, HardwareSpecs, error) {
	if ctx == nil || runner == nil || strings.TrimSpace(sourceLabel) == "" {
		return nil, HardwareSpecs{}, errors.New("compat: context, runner, and sourceLabel are required")
	}
	board, err := runner.Run(ctx, "cat /etc/board.json")
	if err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("read /etc/board.json: %w", err)
	}
	osRel, err := runner.Run(ctx, "cat /etc/openwrt_release")
	if err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("read /etc/openwrt_release: %w", err)
	}
	meminfo, err := runner.Run(ctx, "cat /proc/meminfo")
	if err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("read /proc/meminfo: %w", err)
	}
	dfOut, err := runner.Run(ctx, "df -k /overlay / 2>/dev/null | tail -n 1")
	if err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("read df flash capacity: %w", err)
	}
	unameOut, err := runner.Run(ctx, "uname -m")
	if err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("read uname -m: %w", err)
	}
	pkgMgrOut, _ := runner.Run(ctx, "if command -v apk >/dev/null 2>&1; then echo apk; elif command -v opkg >/dev/null 2>&1; then echo opkg; fi")
	return ParseOpenWrtInspection(board, osRel, meminfo, dfOut, unameOut, pkgMgrOut, sourceLabel)
}

// ParseOpenWrtInspection parses OpenWrt board/release/meminfo/df/uname outputs into
// authenticated observations and hardware specifications.
func ParseOpenWrtInspection(boardJSON, osRelease, meminfo, dfOut, unameOut, pkgMgrOut []byte, sourceLabel string) ([]Observation, HardwareSpecs, error) {
	if strings.TrimSpace(sourceLabel) == "" {
		return nil, HardwareSpecs{}, errors.New("compat: sourceLabel required")
	}
	var board struct {
		Model struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"model"`
	}
	if err := json.Unmarshal(boardJSON, &board); err != nil {
		return nil, HardwareSpecs{}, fmt.Errorf("parse board.json: %w", err)
	}
	rel := parseKeyValueLines(osRelease)
	var obs []Observation
	add := func(field IdentityField, val string) {
		val = strings.TrimSpace(val)
		if val != "" && len(val) <= 256 && !strings.ContainsAny(val, "\r\n\x00") {
			obs = append(obs, Observation{Field: field, Value: val, Source: sourceLabel, Confidence: ConfidenceAuthenticated})
		}
	}

	modelName := strings.TrimSpace(board.Model.Name)
	modelID := strings.TrimSpace(board.Model.ID)
	mfg := ""
	if parts := strings.SplitN(modelName, " ", 2); len(parts) == 2 {
		mfg = parts[0]
	} else if parts := strings.SplitN(modelID, ",", 2); len(parts) == 2 {
		mfg = parts[0]
	}
	add(FieldManufacturer, mfg)
	if modelID != "" {
		add(FieldModel, modelID)
	} else {
		add(FieldModel, modelName)
	}
	if rev := rel["DISTRIB_TARGET"]; rev != "" {
		add(FieldRevision, rev)
	}
	if fw := rel["DISTRIB_RELEASE"]; fw != "" {
		add(FieldFirmware, "OpenWrt "+fw)
	}
	// OpenWrt standard builds do not carry ISP customization or region lock unless explicitly annotated.
	add(FieldRegion, "global")
	add(FieldISPCustomization, "none")

	specs := HardwareSpecs{
		Architecture:   strings.TrimSpace(string(unameOut)),
		PackageManager: strings.TrimSpace(string(pkgMgrOut)),
	}
	if specs.Architecture == "" {
		specs.Architecture = rel["DISTRIB_ARCH"]
	}
	scanner := bufio.NewScanner(bytes.NewReader(meminfo))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					specs.RAMBytes = kb * 1024
				}
			}
			break
		}
	}
	dfFields := strings.Fields(strings.TrimSpace(string(dfOut)))
	if len(dfFields) >= 4 {
		if availKB, err := strconv.ParseUint(dfFields[3], 10, 64); err == nil {
			specs.FlashFreeBytes = availKB * 1024
		}
	}
	return obs, specs, nil
}

func parseKeyValueLines(raw []byte) map[string]string {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// ParseUSPDeviceInfo converts a TR-369/USP Device.DeviceInfo. JSON payload from an
// owner-authorized USP controller into identity observations.
func ParseUSPDeviceInfo(jsonBody []byte, sourceLabel string) ([]Observation, error) {
	if len(jsonBody) == 0 || len(jsonBody) > 64<<10 || strings.TrimSpace(sourceLabel) == "" {
		return nil, errors.New("compat: invalid USP DeviceInfo input")
	}
	var info struct {
		Manufacturer    string `json:"Manufacturer"`
		ModelName       string `json:"ModelName"`
		ProductClass    string `json:"ProductClass"`
		HardwareVersion string `json:"HardwareVersion"`
		SoftwareVersion string `json:"SoftwareVersion"`
		XRegion         string `json:"Region"`
		XISPCustom      string `json:"ISPCustomization"`
	}
	if err := json.Unmarshal(jsonBody, &info); err != nil {
		return nil, fmt.Errorf("parse USP DeviceInfo: %w", err)
	}
	var obs []Observation
	add := func(field IdentityField, val string) {
		val = strings.TrimSpace(val)
		if val != "" && len(val) <= 256 && !strings.ContainsAny(val, "\r\n\x00") {
			obs = append(obs, Observation{Field: field, Value: val, Source: sourceLabel, Confidence: ConfidenceAuthenticated})
		}
	}
	add(FieldManufacturer, info.Manufacturer)
	model := info.ModelName
	if model == "" {
		model = info.ProductClass
	}
	add(FieldModel, model)
	add(FieldRevision, info.HardwareVersion)
	add(FieldFirmware, info.SoftwareVersion)
	add(FieldRegion, info.XRegion)
	add(FieldISPCustomization, info.XISPCustom)
	return obs, nil
}
