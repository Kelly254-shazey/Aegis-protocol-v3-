package core

import (
	"testing"
)

func TestNewEngineInitialisesTelemetry(t *testing.T) {
	eng := NewEngine()
	if eng.telemetry == nil {
		t.Fatal("engine telemetry not initialised")
	}
}

func TestEngineAlreadyRunning(t *testing.T) {
	eng := NewEngine()
	eng.isRunning.Store(true)
	defer eng.isRunning.Store(false)
	err := eng.Start("relay.example:443", "relay.example", 1)
	if err != ErrAlreadyRunning {
		t.Fatalf("got %v want %v", err, ErrAlreadyRunning)
	}
}

func TestEngineFlushBatchNoop(t *testing.T) {
	eng := NewEngine()
	// An empty batch must be a safe no-op even before Start initialises FEC.
	eng.flushBatch(nil)
	eng.flushBatch([][]byte{})
}

func TestEngineStopIsIdempotentWhenStopped(t *testing.T) {
	eng := NewEngine()
	eng.Stop()
	eng.Stop()
	if eng.IsRunning() {
		t.Fatal("engine started after stopping a stopped engine")
	}
}

func TestEngineStartCleansUpAfterDialFailure(t *testing.T) {
	eng := NewEngine()
	// Invalid endpoint fails name resolution before any network handshake.
	err := eng.Start("bad::endpoint", "relay.example", 999999)
	if err == nil {
		t.Fatal("started with an invalid relay endpoint")
	}
	if eng.IsRunning() {
		t.Fatal("engine reported running after a failed start")
	}
	if eng.tunFile != nil {
		t.Fatal("TUN file was not released after a failed start")
	}
}
