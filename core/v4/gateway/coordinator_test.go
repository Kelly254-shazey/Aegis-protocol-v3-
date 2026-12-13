package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"aegis-core/v4/observability"
)

func TestPortableGatewayFailClosedMultiClientAndEgress(t *testing.T) {
	metrics := observability.NewMetrics()
	coord, err := NewCoordinator(netip.MustParseAddr("1.1.1.1"), metrics)
	if err != nil {
		t.Fatal(err)
	}

	// Cannot start hotspot while home upstream is disconnected.
	if err := coord.StartHotspot(); err == nil {
		t.Fatal("started hotspot while upstream disconnected")
	}

	coord.SetUpstreamState(UpstreamConnected, "aegis4")
	if err := coord.StartHotspot(); err != nil {
		t.Fatal(err)
	}

	clients := []struct {
		mac, ip, name string
	}{
		{"aa:bb:cc:dd:ee:01", "10.88.0.10", "phone-1"},
		{"aa:bb:cc:dd:ee:02", "10.88.0.11", "laptop-2"},
		{"aa:bb:cc:dd:ee:03", "10.88.0.12", "tablet-3"},
	}
	for _, cl := range clients {
		if err := coord.RegisterClient(cl.mac, netip.MustParseAddr(cl.ip), cl.name); err != nil {
			t.Fatal(err)
		}
		if !coord.ForwardingAllowed(netip.MustParseAddr(cl.ip)) {
			t.Fatalf("expected forwarding allowed for %s", cl.ip)
		}
	}
	if metrics.HotspotClientsActive.Load() != 3 {
		t.Fatalf("hotspot client metric = %d, want 3", metrics.HotspotClientsActive.Load())
	}

	// Blocking one client drops its forwarding while others continue.
	if err := coord.SetClientBlocked("aa:bb:cc:dd:ee:02", true); err != nil {
		t.Fatal(err)
	}
	if coord.ForwardingAllowed(netip.MustParseAddr("10.88.0.11")) {
		t.Fatal("blocked client still allowed to forward")
	}
	if !coord.ForwardingAllowed(netip.MustParseAddr("10.88.0.10")) {
		t.Fatal("unblocked client blocked unexpectedly")
	}

	// Disconnecting home upstream forces fail-closed across ALL clients.
	coord.SetUpstreamState(UpstreamDisconnected, "")
	for _, cl := range clients {
		if coord.ForwardingAllowed(netip.MustParseAddr(cl.ip)) {
			t.Fatalf("fail-closed violated for %s while upstream disconnected", cl.ip)
		}
	}

	// Restore home connection and verify home egress via TLS observer.
	coord.SetUpstreamState(UpstreamConnected, "aegis4")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"observed_ip": "198.51.100.42"})
	}))
	defer srv.Close()

	if _, err := coord.VerifyHomeEgress(context.Background(), srv.Client(), srv.URL+"/v4/egress", netip.MustParseAddr("203.0.113.9")); err == nil {
		t.Fatal("expected egress mismatch error")
	}
	got, err := coord.VerifyHomeEgress(context.Background(), srv.Client(), srv.URL+"/v4/egress", netip.MustParseAddr("198.51.100.42"))
	if err != nil || got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("egress verification failed: got=%v err=%v", got, err)
	}
}
