package telemetry

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type recordingListener struct {
	updates chan CellularMetrics
}

func (l *recordingListener) OnRadioMetricsUpdated(metrics CellularMetrics) {
	l.updates <- metrics
}

func TestUpdateFromAndroidPublishesConsistentSnapshots(t *testing.T) {
	const updateCount = 256

	manager := NewManager()
	listener := &recordingListener{updates: make(chan CellularMetrics, updateCount)}
	manager.RegisterListener(listener)

	expected := make(map[string]CellularMetrics, updateCount)
	var updates sync.WaitGroup
	for i := 0; i < updateCount; i++ {
		cellID := fmt.Sprintf("cell-%d", i)
		metrics := CellularMetrics{
			RSRP:         -100 + i,
			RSRQ:         -20 + i%10,
			RSSNR:        i,
			CellID:       cellID,
			NetworkType:  fmt.Sprintf("network-%d", i),
			MeasuredLoss: float64(i) / updateCount,
		}
		expected[cellID] = metrics

		updates.Add(1)
		go func(metrics CellularMetrics) {
			defer updates.Done()
			manager.UpdateFromAndroid(
				metrics.RSRP,
				metrics.RSRQ,
				metrics.RSSNR,
				metrics.CellID,
				metrics.NetworkType,
				metrics.MeasuredLoss,
			)
		}(metrics)
	}
	updates.Wait()
	close(listener.updates)

	seen := make(map[string]bool, updateCount)
	for got := range listener.updates {
		want, ok := expected[got.CellID]
		if !ok {
			t.Fatalf("unexpected cell ID in callback: %q", got.CellID)
		}
		if seen[got.CellID] {
			t.Fatalf("duplicate callback snapshot for %q", got.CellID)
		}
		seen[got.CellID] = true
		if got.RSRP != want.RSRP ||
			got.RSRQ != want.RSRQ ||
			got.RSSNR != want.RSSNR ||
			got.NetworkType != want.NetworkType ||
			got.MeasuredLoss != want.MeasuredLoss {
			t.Errorf("callback snapshot for %q = %+v, want matching update %+v", got.CellID, got, want)
		}
		if got.LastUpdated.IsZero() {
			t.Errorf("callback snapshot for %q has no update time", got.CellID)
		}
	}
	if len(seen) != updateCount {
		t.Fatalf("received %d unique snapshots, want %d", len(seen), updateCount)
	}

	current := manager.Current()
	if current.LastUpdated.IsZero() || time.Since(current.LastUpdated) < 0 {
		t.Fatalf("current snapshot has invalid update time: %v", current.LastUpdated)
	}
}
