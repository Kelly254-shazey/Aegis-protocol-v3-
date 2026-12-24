package netregression

import (
	"aegis-core/v4/routerlifecycle"
	"testing"
)

func TestCompareRegressionAndEnvironmentHonesty(t *testing.T) {
	base := routerlifecycle.NetworkBaseline{
		WANInterface:       "eth0.2",
		WANIP:              "203.0.113.10",
		DefaultGateway:     "203.0.113.1",
		LANInterfaces:      []string{"br-lan"},
		DHCPActive:         true,
		DNSServers:         []string{"1.1.1.1"},
		NATActive:          true,
		FirewallRuleCount:  40,
		WiFiSSIDs:          []string{"HomeWiFi"},
		RoutingTableDigest: "routehash-1",
	}
	before := Snapshot{
		Environment:    EnvSimulatedLab,
		Baseline:       base,
		LatencyMs:      12.0,
		ThroughputMbps: 120.0,
		PacketLossPct:  0.1,
		RAMUsedBytes:   18 << 20,
	}
	afterGood := Snapshot{
		Environment:    EnvSimulatedLab,
		Baseline:       base,
		LatencyMs:      15.0,
		ThroughputMbps: 108.0,
		PacketLossPct:  0.2,
		RAMUsedBytes:   26 << 20,
	}
	thresh := Thresholds{
		MaxLatencyDeltaMs:  10.0,
		MinThroughputRatio: 0.80,
		MaxPacketLossDelta: 1.0,
		MaxRAMDeltaBytes:   16 << 20,
	}
	rep, err := Compare(before, afterGood, routerlifecycle.AuthorizedDelta{}, thresh)
	if err != nil {
		t.Fatalf("Compare valid: %v", err)
	}
	if !rep.Passed || rep.HardwareValidated {
		t.Fatalf("simulated run must pass regression but NEVER set HardwareValidated=true: %+v", rep)
	}

	// Regression on latency/throughput or firewall flush must fail.
	afterBad := afterGood
	afterBad.ThroughputMbps = 40.0
	repBad, err := Compare(before, afterBad, routerlifecycle.AuthorizedDelta{}, thresh)
	if err != nil {
		t.Fatalf("Compare unexpected error: %v", err)
	}
	if repBad.Passed || len(repBad.Failures) == 0 {
		t.Fatalf("expected throughput regression failure, got %+v", repBad)
	}

	afterFlush := afterGood
	afterFlush.Baseline.FirewallRuleCount = 0
	repFlush, err := Compare(before, afterFlush, routerlifecycle.AuthorizedDelta{}, thresh)
	if err != nil {
		t.Fatalf("Compare flush error: %v", err)
	}
	if repFlush.Passed {
		t.Fatalf("expected firewall flush regression failure")
	}
}
