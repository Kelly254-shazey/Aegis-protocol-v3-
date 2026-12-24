// Package netregression evaluates pre- and post-installation router networking
// invariants and performance thresholds while distinguishing simulated tests
// from physical router hardware validation.
package netregression

import (
	"aegis-core/v4/routerlifecycle"
	"errors"
	"fmt"
	"time"
)

const (
	EnvSimulatedLab     = "simulated-lab"
	EnvVirtualVM        = "virtual-vm"
	EnvPhysicalHardware = "physical-hardware"
)

// Snapshot captures networking baseline and metrics before or after installation.
type Snapshot struct {
	Environment    string                          `json:"environment"`
	Baseline       routerlifecycle.NetworkBaseline `json:"baseline"`
	LatencyMs      float64                         `json:"latency_ms"`
	ThroughputMbps float64                         `json:"throughput_mbps"`
	PacketLossPct  float64                         `json:"packet_loss_pct"`
	RAMUsedBytes   uint64                          `json:"ram_used_bytes"`
	CPUUsedPct     float64                         `json:"cpu_used_pct"`
	CapturedAt     time.Time                       `json:"captured_at"`
}

// Thresholds bounds acceptable regression deltas for router stability.
type Thresholds struct {
	MaxLatencyDeltaMs  float64 `json:"max_latency_delta_ms"`
	MinThroughputRatio float64 `json:"min_throughput_ratio"`
	MaxPacketLossDelta float64 `json:"max_packet_loss_delta"`
	MaxRAMDeltaBytes   uint64  `json:"max_ram_delta_bytes"`
}

// Report records regression comparison outcomes with honest environment attribution.
type Report struct {
	Environment       string   `json:"environment"`
	Passed            bool     `json:"passed"`
	HardwareValidated bool     `json:"hardware_validated"`
	Failures          []string `json:"failures,omitempty"`
	ThroughputRatio   float64  `json:"throughput_ratio"`
	LatencyDeltaMs    float64  `json:"latency_delta_ms"`
	PacketLossDelta   float64  `json:"packet_loss_delta"`
	RAMDeltaBytes     int64    `json:"ram_delta_bytes"`
}

// Compare evaluates post-installation networking invariants and thresholds.
// HardwareValidated is set true ONLY when Environment == EnvPhysicalHardware and Passed == true.
func Compare(before, after Snapshot, delta routerlifecycle.AuthorizedDelta, thresh Thresholds) (Report, error) {
	if before.Environment == "" || after.Environment == "" || before.Environment != after.Environment {
		return Report{}, errors.New("matching non-empty environment classification required")
	}
	switch before.Environment {
	case EnvSimulatedLab, EnvVirtualVM, EnvPhysicalHardware:
	default:
		return Report{}, fmt.Errorf("unrecognized environment %q", before.Environment)
	}
	rep := Report{
		Environment:     after.Environment,
		LatencyDeltaMs:  after.LatencyMs - before.LatencyMs,
		PacketLossDelta: after.PacketLossPct - before.PacketLossPct,
		RAMDeltaBytes:   int64(after.RAMUsedBytes) - int64(before.RAMUsedBytes),
	}
	if before.ThroughputMbps > 0 {
		rep.ThroughputRatio = after.ThroughputMbps / before.ThroughputMbps
	}
	if err := routerlifecycle.VerifyPreserved(before.Baseline, after.Baseline, delta); err != nil {
		rep.Failures = append(rep.Failures, err.Error())
	}
	if thresh.MaxLatencyDeltaMs > 0 && rep.LatencyDeltaMs > thresh.MaxLatencyDeltaMs {
		rep.Failures = append(rep.Failures, fmt.Sprintf("latency delta %.2fms exceeds %.2fms", rep.LatencyDeltaMs, thresh.MaxLatencyDeltaMs))
	}
	if thresh.MinThroughputRatio > 0 && before.ThroughputMbps > 0 && rep.ThroughputRatio < thresh.MinThroughputRatio {
		rep.Failures = append(rep.Failures, fmt.Sprintf("throughput ratio %.2f below %.2f", rep.ThroughputRatio, thresh.MinThroughputRatio))
	}
	if thresh.MaxPacketLossDelta > 0 && rep.PacketLossDelta > thresh.MaxPacketLossDelta {
		rep.Failures = append(rep.Failures, fmt.Sprintf("packet loss delta %.2f%% exceeds %.2f%%", rep.PacketLossDelta, thresh.MaxPacketLossDelta))
	}
	if thresh.MaxRAMDeltaBytes > 0 && after.RAMUsedBytes > before.RAMUsedBytes && (after.RAMUsedBytes-before.RAMUsedBytes) > thresh.MaxRAMDeltaBytes {
		rep.Failures = append(rep.Failures, "ram usage delta exceeds threshold")
	}
	rep.Passed = len(rep.Failures) == 0
	rep.HardwareValidated = rep.Passed && after.Environment == EnvPhysicalHardware
	return rep, nil
}
