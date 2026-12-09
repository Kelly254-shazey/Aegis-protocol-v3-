package core

import (
	"testing"
	"time"
)

func TestEngineLifecycle(t *testing.T) {
	eng := NewEngine()
	if eng == nil {
		t.Fatalf("Failed to create engine")
	}

	if eng.IsRunning() {
		t.Fatalf("Engine should not be running initially")
	}

	// Update radio metrics before connection
	eng.UpdateRadioMetrics(-85, -10, 15, "Cell-404-01-A", "LTE", 0.02)

	up, down, rec := eng.Metrics()
	if up != 0 || down != 0 || rec != 0 {
		t.Fatalf("Initial metrics should be 0, got up=%d down=%d rec=%d", up, down, rec)
	}

	// Calling Stop when not running should be a graceful no-op
	eng.Stop()

	// Wait briefly to ensure no goroutine leaks
	time.Sleep(50 * time.Millisecond)
}

func TestEngineRejectsInvalidStartConfiguration(t *testing.T) {
	tests := []struct {
		name, relayEndpoint, serverName string
		tunFd                           int
	}{
		{name: "missing relay", relayEndpoint: "", serverName: "relay.example", tunFd: 1},
		{name: "missing server name", relayEndpoint: "relay.example:443", serverName: "", tunFd: 1},
		{name: "missing TUN descriptor", relayEndpoint: "relay.example:443", serverName: "relay.example", tunFd: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := NewEngine()
			if err := engine.Start(tt.relayEndpoint, tt.serverName, tt.tunFd); err == nil {
				t.Fatal("invalid engine configuration accepted")
			}
			if engine.IsRunning() {
				t.Fatal("invalid engine configuration started")
			}
			engine.Stop()
		})
	}
}
