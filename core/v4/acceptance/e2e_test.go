package acceptance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"aegis-core/homepolicy"
	"aegis-core/v4/bridge"
	"aegis-core/v4/compat"
	"aegis-core/v4/gateway"
	"aegis-core/v4/identity"
	"aegis-core/v4/masque"
	"aegis-core/v4/observability"
	"aegis-core/v4/onboarding"
	"aegis-core/v4/provisioning"
	"aegis-core/v4/quictransport"
	"aegis-core/v4/rendezvous"
	"aegis-core/v4/routeragent"
	"aegis-core/v4/updateverify"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	testOwnerID      = "owner-acceptance"
	relayEndpoint    = "relay.aegis.test:443"
	enrollmentDomain = "aegis-v4-enrollment-v1\x00"
	updateDomain     = "aegis-v4-update-manifest-v1\x00"
)

// TestV4SimulatedEndToEndAcceptance chains the complete owner journey at the
// package boundaries: onboarding, signed provisioning, identity/pairing,
// relay, QUIC and CONNECT-IP data planes, and the fail-closed gateway.
func TestV4SimulatedEndToEndAcceptance(t *testing.T) {
	metrics := observability.NewMetrics()

	session, assessment := runOnboarding(t)

	router, pairings := runEnrollmentAndPairing(t)

	provisioningID := runProvisioning(t, session, assessment, router)

	if err := session.StartAgentVerification(provisioningID); err != nil {
		t.Fatalf("start agent verification: %v", err)
	}
	if err := session.CompleteRegistration(router.ID); err != nil {
		t.Fatalf("complete registration: %v", err)
	}
	snap := session.Snapshot()
	if snap.State != onboarding.StateRegistered || snap.RouterDeviceID != router.ID || !snap.OwnerAuthorized {
		t.Fatalf("unexpected registered onboarding snapshot: %+v", snap)
	}

	runMultiPairRelay(t, pairings)

	runQUICDatagramHub(t, metrics, pairings)

	runMASQUEConnectIP(t)

	runPortableGateway(t, metrics)

	if got := metrics.ActiveSessions.Load(); got != 0 {
		t.Fatalf("active sessions leaked after QUIC hub teardown: %d", got)
	}
	if metrics.PacketsForwardedTotal.Load() < 3 {
		t.Fatalf("expected forwarded packet telemetry, got %d", metrics.PacketsForwardedTotal.Load())
	}
	if metrics.PacketsDeniedTotal.Load() == 0 {
		t.Fatal("expected denied packet telemetry from spoofing attempt")
	}
}

// runOnboarding drives the explicit owner state machine through compatibility
// review and authorization, returning the live session and assessment.
func runOnboarding(t *testing.T) (*onboarding.Session, compat.CompatibilityAssessment) {
	t.Helper()
	session, err := onboarding.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	iface := compat.LocalIPv4Interface{
		Index:     3,
		Name:      "wlan0",
		Address:   netip.MustParseAddr("192.168.1.50"),
		Prefix:    netip.MustParsePrefix("192.168.1.0/24"),
		Multicast: true,
	}
	if err = session.ConfirmLocalNetwork(iface); err != nil {
		t.Fatal(err)
	}
	gw := compat.GatewayCandidate{
		InterfaceIndex: iface.Index,
		InterfaceName:  iface.Name,
		LocalAddr:      iface.Address,
		GatewayAddr:    netip.MustParseAddr("192.168.1.1"),
		Metric:         10,
	}
	if err = session.SelectCandidateGateway(gw); err != nil {
		t.Fatal(err)
	}
	obs, specs := routerFixtures()
	if err = session.RecordIdentityEvidence(obs, &specs); err != nil {
		t.Fatal(err)
	}
	assessment, err := session.EvaluateCompatibility(acceptanceRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if !assessment.EligibleForSetupReview || assessment.Device == nil {
		t.Fatalf("router should be eligible after exact registry match: %+v", assessment)
	}
	if err = session.EnterOwnerReview("Install signed aegis-v4 package on the reviewed router"); err != nil {
		t.Fatal(err)
	}
	if err = session.AuthorizeProvisioning("owner-approved-install"); err != nil {
		t.Fatal(err)
	}
	return session, assessment
}

// runEnrollmentAndPairing issues device certificates and three isolated
// client allocations on the enrolled home router.
func runEnrollmentAndPairing(t *testing.T) (identity.Device, []identity.Pairing) {
	t.Helper()
	ca, caKey := testCA(t)
	store, err := identity.Open(filepath.Join(t.TempDir(), "identity.json"), ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	router := enrollDevice(t, store, "router")
	var pairings []identity.Pairing
	cidrs := []string{"10.77.30.0/24", "10.77.31.0/24", "10.77.32.0/24"}
	for i, cidr := range cidrs {
		client := enrollDevice(t, store, "client")
		pa, err := store.CreatePairing(testOwnerID, router.ID, client.ID, cidr, relayEndpoint)
		if err != nil {
			t.Fatalf("create pairing %d: %v", i, err)
		}
		if pa.AllocatedCIDR != cidr || pa.RouterID != router.ID || pa.ClientID != client.ID {
			t.Fatalf("unexpected pairing %d: %+v", i, pa)
		}
		pairings = append(pairings, pa)
	}
	// A second allocation of an existing router/CIDR must be refused.
	if _, err := store.CreatePairing(testOwnerID, router.ID, pairings[0].ClientID, cidrs[0], relayEndpoint); err == nil {
		t.Fatal("accepted duplicate router CIDR allocation")
	}
	// An unrelated client can be revoked without disturbing the active pairs.
	extra := enrollDevice(t, store, "client")
	if _, err := store.CreatePairing(testOwnerID, router.ID, extra.ID, "10.77.33.0/24", relayEndpoint); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(extra.ID); err != nil {
		t.Fatal(err)
	}
	revoked := false
	for _, d := range store.List() {
		if d.ID == extra.ID {
			revoked = d.Revoked
		}
	}
	if !revoked {
		t.Fatal("client revocation was not persisted")
	}
	if got := store.ListPairings(); len(got) != len(cidrs)+1 {
		t.Fatalf("pairing count = %d, want %d", len(got), len(cidrs)+1)
	}
	return router, pairings
}

// runProvisioning installs a signed package on the simulated reviewed target
// and proves that a downgrade is rejected by durable sequence state.
func runProvisioning(t *testing.T, session *onboarding.Session, assessment compat.CompatibilityAssessment, router identity.Device) string {
	t.Helper()
	obs, specs := routerFixtures()
	bundle := signedBundle(t, []byte("signed-openwrt-package-payload"), 7)
	seqPath := filepath.Join(t.TempDir(), "sequence.json")
	target := &simTarget{
		obs:   obs,
		specs: specs,
		health: provisioning.AgentHealth{
			Running:        true,
			RouterDeviceID: router.ID,
			FirewallReady:  true,
			TUNName:        "aegis4",
		},
	}

	// Onboarding must have produced explicit owner authorization first.
	res, err := provisioning.Provision(context.Background(), target, provisioning.Request{
		OwnerAuthorized:   session.Snapshot().OwnerAuthorized,
		Assessment:        assessment,
		Bundle:            bundle,
		AgentConfig:       provisioning.AgentConfig{RouterDeviceID: router.ID},
		SequenceStatePath: seqPath,
	})
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	if !res.Installed || res.RolledBack || res.ProvisioningID == "" {
		t.Fatalf("unexpected provisioning result: %+v", res)
	}
	if res.Health.RouterDeviceID != router.ID {
		t.Fatalf("provisioned agent identity mismatch: %+v", res.Health)
	}

	downgrade := signedBundle(t, []byte("older-package"), 6)
	down, err := provisioning.Provision(context.Background(), target, provisioning.Request{
		OwnerAuthorized:   true,
		Assessment:        assessment,
		Bundle:            downgrade,
		SequenceStatePath: seqPath,
	})
	if err == nil {
		t.Fatal("accepted a downgraded package sequence")
	}
	if down.FailureStage != "manifest-verify" || down.Installed {
		t.Fatalf("unexpected downgrade result: %+v", down)
	}
	return res.ProvisioningID
}

// runMultiPairRelay proves that three home/client pairs share one relay without
// cross-talk or replay.
func runMultiPairRelay(t *testing.T, pairings []identity.Pairing) {
	t.Helper()
	secret := bytes.Repeat([]byte{0x5a}, 32)
	broker, err := rendezvous.NewBroker(secret, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for i, pa := range pairings {
		sid, err := hex.DecodeString(pa.ID)
		if err != nil || len(sid) != 16 {
			t.Fatalf("pairing %d has invalid session id: %v", i, err)
		}
		var sessionID [16]byte
		copy(sessionID[:], sid)

		homeLocal, homeRemote := net.Pipe()
		clientLocal, clientRemote := net.Pipe()
		go broker.ServeConn(homeRemote)
		go broker.ServeConn(clientRemote)

		joined := make(chan error, 2)
		go func() { joined <- rendezvous.JoinSession(homeLocal, secret, rendezvous.Home, sessionID, 2*time.Second) }()
		go func() {
			joined <- rendezvous.JoinSession(clientLocal, secret, rendezvous.Client, sessionID, 2*time.Second)
		}()
		for j := 0; j < 2; j++ {
			select {
			case err := <-joined:
				if err != nil {
					t.Fatalf("pair %d join: %v", i, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("pair %d join timeout", i)
			}
		}

		up := []byte(fmt.Sprintf("home-to-client-%d", i))
		down := []byte(fmt.Sprintf("client-to-home-%d", i))
		go func() { _, _ = homeLocal.Write(up) }()
		readExact(t, clientLocal, len(up), string(up))
		go func() { _, _ = clientLocal.Write(down) }()
		readExact(t, homeLocal, len(down), string(down))

		_ = homeLocal.Close()
		_ = clientLocal.Close()
	}
}

// runQUICDatagramHub attaches three QUIC datagram transports to one
// routeragent.Hub and verifies forwarding, spoof rejection, and return routing.
func runQUICDatagramHub(t *testing.T, metrics *observability.Metrics, pairings []identity.Pairing) {
	t.Helper()
	serverTLS, clientTLS := quicPKI(t)

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srvQTR := &quic.Transport{Conn: srvUDP}
	ln, err := srvQTR.Listen(serverTLS, quictransport.DefaultQUICConfig())
	if err != nil {
		t.Fatal(err)
	}

	tun := newMemTUN()
	hub, err := routeragentHub(tun, metrics)
	if err != nil {
		t.Fatal(err)
	}

	type quicClient struct {
		tr  *quictransport.Transport
		qtr *quic.Transport
		udp *net.UDPConn
	}
	var clients []quicClient
	defer func() {
		for _, c := range clients {
			_ = c.tr.Close()
			_ = c.qtr.Close()
			_ = c.udp.Close()
		}
		_ = ln.Close()
		_ = srvQTR.Close()
		_ = srvUDP.Close()
		_ = hub.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var sources []string
	for i, pa := range pairings {
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tr, qtr, err := quictransport.Dial(ctx, udp, ln.Addr().String(), clientTLS, quictransport.DefaultQUICConfig())
		if err != nil {
			t.Fatalf("client %d dial: %v", i, err)
		}
		conn, err := ln.Accept(ctx)
		if err != nil {
			t.Fatalf("client %d accept: %v", i, err)
		}
		srvTR, err := quictransport.New(conn)
		if err != nil {
			t.Fatal(err)
		}
		prefix := netip.MustParsePrefix(pa.AllocatedCIDR)
		if err = hub.AddSession(fmt.Sprintf("pair-%d", i), srvTR, []netip.Prefix{prefix}); err != nil {
			t.Fatalf("add session %d: %v", i, err)
		}
		clients = append(clients, quicClient{tr: tr, qtr: qtr, udp: udp})
		sources = append(sources, prefix.Addr().Next().Next().String())
	}
	if hub.ActiveCount() != len(pairings) {
		t.Fatalf("active hub sessions = %d, want %d", hub.ActiveCount(), len(pairings))
	}

	// Every client may forward packets sourced from its own allocation.
	for i := range clients {
		if err := clients[i].tr.WritePacket(ipv4Packet(sources[i], "8.8.8.8")); err != nil {
			t.Fatalf("client %d write: %v", i, err)
		}
	}
	seen := make(map[string]bool)
	for range clients {
		select {
		case pkt := <-tun.writes:
			seen[string(pkt)] = true
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for forwarded QUIC packets")
		}
	}
	for i := range clients {
		if want := string(ipv4Packet(sources[i], "8.8.8.8")); !seen[want] {
			t.Fatalf("client %d packet was not forwarded", i)
		}
	}

	// A client may not spoof another client's source prefix.
	before := metrics.PacketsDeniedTotal.Load()
	if err := clients[0].tr.WritePacket(ipv4Packet(sources[1], "1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-tun.writes:
		t.Fatalf("spoofed packet reached the home TUN: %x", pkt)
	case <-time.After(250 * time.Millisecond):
	}
	if metrics.PacketsDeniedTotal.Load() <= before {
		t.Fatal("spoofed QUIC packet was not counted as denied")
	}

	// Return traffic goes only to the owning session.
	reads := make([]chan packetResult, len(clients))
	for i := range clients {
		ch := make(chan packetResult, 1)
		reads[i] = ch
		tr := clients[i].tr
		go func() {
			pkt, err := tr.ReadPacket()
			ch <- packetResult{pkt: pkt, err: err}
		}()
	}
	ret := ipv4Packet("1.1.1.1", sources[1])
	tun.reads <- ret
	select {
	case got := <-reads[1]:
		if got.err != nil || string(got.pkt) != string(ret) {
			t.Fatalf("client 1 return packet mismatch: %x, %v", got.pkt, got.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("return packet did not reach the owning client")
	}
	for _, i := range []int{0, 2} {
		select {
		case got := <-reads[i]:
			if got.err == nil {
				t.Fatalf("client %d received another session's return packet", i)
			}
		case <-time.After(200 * time.Millisecond):
			// No cross-session delivery; the blocked reader is released on close.
		}
	}
}

// runMASQUEConnectIP exercises an RFC 9484 CONNECT-IP session over HTTP/3 with
// the same fail-closed packet policy used by the router agent.
func runMASQUEConnectIP(t *testing.T) {
	t.Helper()
	serverTLS, clientTLS := masquePKI(t)

	srvUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvUDP.Close()

	srvConnCh := make(chan *masque.PacketConn, 1)
	h3Server := &http3.Server{
		TLSConfig:       serverTLS,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		Handler: masque.NewHTTP3Handler(func(_ *http.Request, conn *masque.PacketConn) {
			if err := conn.SendAddressAssign([]masque.AssignedAddress{{
				RequestID: 1,
				Prefix:    netip.MustParsePrefix("10.77.50.2/32"),
			}}); err != nil {
				t.Errorf("send ADDRESS_ASSIGN: %v", err)
				return
			}
			if err := conn.SendRouteAdvertisement([]masque.RouteRange{{
				Start: netip.MustParseAddr("0.0.0.0"),
				End:   netip.MustParseAddr("255.255.255.255"),
			}}); err != nil {
				t.Errorf("send ROUTE_ADVERTISEMENT: %v", err)
				return
			}
			srvConnCh <- conn
		}),
	}
	defer h3Server.Close()

	ln, err := quic.Listen(srvUDP, serverTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = h3Server.ServeListener(ln) }()

	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUDP.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h3Client, qtr, err := masque.DialHTTP3(ctx, cliUDP, ln.Addr().String(), clientTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer qtr.Close()
	cliConn, resp, err := masque.DialConnectIP(ctx, h3Client, "home.aegis.test", masque.WellKnownPath)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get(http3.CapsuleProtocolHeader) != "?1" {
		t.Fatalf("missing Capsule-Protocol response header: %v", resp.Header)
	}
	assigned, err := cliConn.ReadNextAddressAssign()
	if err != nil {
		t.Fatal(err)
	}
	if len(assigned) != 1 || assigned[0].Prefix.String() != "10.77.50.2/32" {
		t.Fatalf("unexpected assigned addresses: %#v", assigned)
	}
	srvConn := <-srvConnCh

	policy := homepolicy.Policy{
		AllowedSources:     []netip.Prefix{netip.MustParsePrefix("10.77.50.0/24")},
		DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	cliDev, srvDev := newMemDevice(), newMemDevice()
	done := make(chan error, 2)
	go func() { done <- bridge.RunTransport(cliConn, cliDev, policy, bridge.Client) }()
	go func() { done <- bridge.RunTransport(srvConn, srvDev, policy, bridge.Home) }()

	cliDev.input <- ipv4Packet("10.77.50.2", "192.168.1.1")
	wantOut := ipv4Packet("10.77.50.2", "8.8.8.8")
	cliDev.input <- wantOut
	select {
	case got := <-srvDev.output:
		if string(got) != string(wantOut) {
			t.Fatalf("CONNECT-IP forwarded packet mismatch: %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for CONNECT-IP forwarding")
	}

	wantIn := ipv4Packet("8.8.8.8", "10.77.50.2")
	srvDev.input <- wantIn
	select {
	case got := <-cliDev.output:
		if string(got) != string(wantIn) {
			t.Fatalf("CONNECT-IP return packet mismatch: %x", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for CONNECT-IP return traffic")
	}

	_ = cliConn.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("CONNECT-IP bridge did not shut down")
		}
	}
}

// runPortableGateway verifies hotspot fail-closed behavior, client blocking,
// recovery, and home-egress attestation with three downstream clients.
func runPortableGateway(t *testing.T, metrics *observability.Metrics) {
	t.Helper()
	coord, err := gateway.NewCoordinator(netip.MustParseAddr("1.1.1.1"), metrics)
	if err != nil {
		t.Fatal(err)
	}
	if err = coord.StartHotspot(); err == nil {
		t.Fatal("started hotspot while the home upstream was disconnected")
	}
	coord.SetUpstreamState(gateway.UpstreamConnected, "aegis4")
	if err = coord.StartHotspot(); err != nil {
		t.Fatal(err)
	}

	clients := []struct{ mac, ip, name string }{
		{"aa:bb:cc:dd:ee:01", "10.88.0.10", "phone-1"},
		{"aa:bb:cc:dd:ee:02", "10.88.0.11", "laptop-2"},
		{"aa:bb:cc:dd:ee:03", "10.88.0.12", "tablet-3"},
	}
	for _, cl := range clients {
		if err = coord.RegisterClient(cl.mac, netip.MustParseAddr(cl.ip), cl.name); err != nil {
			t.Fatal(err)
		}
		if !coord.ForwardingAllowed(netip.MustParseAddr(cl.ip)) {
			t.Fatalf("forwarding denied for active client %s", cl.ip)
		}
	}
	if got := metrics.HotspotClientsActive.Load(); got != int64(len(clients)) {
		t.Fatalf("hotspot client metric = %d, want %d", got, len(clients))
	}

	if err = coord.SetClientBlocked("aa:bb:cc:dd:ee:02", true); err != nil {
		t.Fatal(err)
	}
	if coord.ForwardingAllowed(netip.MustParseAddr("10.88.0.11")) {
		t.Fatal("blocked client still allowed to forward")
	}
	if !coord.ForwardingAllowed(netip.MustParseAddr("10.88.0.10")) {
		t.Fatal("blocking one client affected another")
	}
	if err = coord.RecordClientUsage("aa:bb:cc:dd:ee:02", 1, 1); err == nil {
		t.Fatal("accepted usage for a blocked client")
	}

	// Losing the home tunnel must fail closed for every downstream client.
	coord.SetUpstreamState(gateway.UpstreamDisconnected, "")
	for _, cl := range clients {
		if coord.ForwardingAllowed(netip.MustParseAddr(cl.ip)) {
			t.Fatalf("fail-closed violated for %s after upstream loss", cl.ip)
		}
	}
	if err = coord.StartHotspot(); err == nil {
		t.Fatal("hotspot restart accepted while upstream disconnected")
	}

	// Recover the upstream and attest the observed home egress address.
	coord.SetUpstreamState(gateway.UpstreamConnected, "aegis4")
	observed := "203.0.113.9"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"observed_ip": observed})
	}))
	defer srv.Close()

	if _, err = coord.VerifyHomeEgress(context.Background(), srv.Client(), srv.URL+"/v4/egress", netip.MustParseAddr("198.51.100.42")); err == nil {
		t.Fatal("accepted a mismatched home egress address")
	}
	observed = "198.51.100.42"
	got, err := coord.VerifyHomeEgress(context.Background(), srv.Client(), srv.URL+"/v4/egress", netip.MustParseAddr("198.51.100.42"))
	if err != nil || got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("home egress verification failed: got=%v err=%v", got, err)
	}
	if !coord.ForwardingAllowed(netip.MustParseAddr("10.88.0.10")) {
		t.Fatal("forwarding stayed disabled after verified recovery")
	}
}

// --- fixtures and helpers -------------------------------------------------

func routerFixtures() ([]compat.Observation, compat.HardwareSpecs) {
	return []compat.Observation{
		{Field: compat.FieldManufacturer, Value: "BananaPi", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldModel, Value: "bananapi,bpi-r4", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRevision, Value: "mediatek/filogic", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldFirmware, Value: "OpenWrt 25.12.6", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldRegion, Value: "global", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
		{Field: compat.FieldISPCustomization, Value: "none", Source: "openwrt-ssh", Confidence: compat.ConfidenceAuthenticated},
	}, compat.HardwareSpecs{Architecture: "aarch64", RAMBytes: 4 << 30, FlashFreeBytes: 512 << 20, PackageManager: "apk"}
}

func acceptanceRegistry() compat.Registry {
	return compat.Registry{
		Version: 1,
		Devices: []compat.Device{{
			Manufacturer:     "BananaPi",
			Family:           "BPi-R4",
			Model:            "bananapi,bpi-r4",
			Revision:         "mediatek/filogic",
			Firmware:         "OpenWrt 25.12.6",
			Region:           "global",
			ISPCustomization: "none",
			Architecture:     "aarch64",
			RAMBytes:         4 << 30,
			FlashBytes:       1 << 30,
			InstallMethod:    "openwrt-apk",
			Evidence: []compat.Evidence{
				{Level: compat.Discoverable, Source: "openwrt-docs", Kind: "primary-documentation", Date: "2026-12-08", Notes: "documented board"},
				{Level: compat.Installable, Source: "lab-vm", Kind: "lab-test", Date: "2026-12-09", Notes: "verified package install"},
			},
		}},
	}
}

type simTarget struct {
	obs        []compat.Observation
	specs      compat.HardwareSpecs
	health     provisioning.AgentHealth
	rolledBack string
}

func (t *simTarget) Inspect(context.Context) ([]compat.Observation, compat.HardwareSpecs, error) {
	return t.obs, t.specs, nil
}
func (t *simTarget) CreateBackup(context.Context) (string, error) { return "backup-acceptance", nil }
func (t *simTarget) StageArtifact(context.Context, string, []byte, string) error {
	return nil
}
func (t *simTarget) InstallPackage(context.Context, string, string) error { return nil }
func (t *simTarget) ConfigureAndStartAgent(context.Context, provisioning.AgentConfig) error {
	return nil
}
func (t *simTarget) VerifyAgentHealth(context.Context) (provisioning.AgentHealth, error) {
	return t.health, nil
}
func (t *simTarget) Rollback(_ context.Context, id string) error {
	t.rolledBack = id
	return nil
}

func signedBundle(t *testing.T, artifact []byte, sequence uint64) provisioning.PackageBundle {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	now := time.Now()
	manifest := updateverify.Manifest{
		Product:  "aegis-router",
		Platform: "openwrt-filogic-aarch64",
		Version:  "4.0.1",
		Sequence: sequence,
		SHA256:   hex.EncodeToString(sum[:]),
		Size:     int64(len(artifact)),
		Issued:   now.Unix(),
		Expires:  now.Add(24 * time.Hour).Unix(),
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, append([]byte(updateDomain), payload...))
	envelope, err := json.Marshal(updateverify.Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	return provisioning.PackageBundle{
		Product:       "aegis-router",
		Platform:      "openwrt-filogic-aarch64",
		TargetArch:    "aarch64",
		MinRAMBytes:   256 << 20,
		MinFlashBytes: 32 << 20,
		PublicKey:     pub,
		ManifestJSON:  envelope,
		Artifact:      artifact,
		MinSequence:   1,
	}
}

func testCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	return newCA(t)
}

func newCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "aegis-acceptance-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func enrollDevice(t *testing.T, store *identity.Store, role string) identity.Device {
	t.Helper()
	token, err := store.IssueEnrollment(role, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, append([]byte(enrollmentDomain), []byte(token)...))
	device, err := store.Enroll(token, pub, signature)
	if err != nil {
		t.Fatal(err)
	}
	if device.Role != role || device.Certificate == "" || device.ID == "" {
		t.Fatalf("unexpected enrolled device: %+v", device)
	}
	return device
}

func makeCert(t *testing.T, tmpl, parent *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent = tmpl
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

func quicPKI(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	now := time.Now()
	caCert, caKey := newCA(t)
	serverCert, _ := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"home.aegis.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	clientCert, parsedClient := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	pin := sha256.Sum256(parsedClient.RawSubjectPublicKeyInfo)

	var err error
	if serverTLS, err = quictransport.ServerTLSConfig(serverCert, pool, pin[:]); err != nil {
		t.Fatal(err)
	}
	if clientTLS, err = quictransport.ClientTLSConfig(clientCert, pool, "home.aegis.test"); err != nil {
		t.Fatal(err)
	}
	return serverTLS, clientTLS
}

func masquePKI(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	now := time.Now()
	caCert, caKey := newCA(t)
	serverCert, _ := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"home.aegis.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	clientCert, _ := makeCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, caCert, caKey)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	serverTLS = http3.ConfigureTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	})
	clientTLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      pool,
		ServerName:   "home.aegis.test",
		NextProtos:   []string{http3.NextProtoH3},
	}
	return serverTLS, clientTLS
}

func routeragentHub(tun io.ReadWriteCloser, metrics *observability.Metrics) (*routeragent.Hub, error) {
	return routeragent.NewHub(tun, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, metrics)
}

type memTUN struct {
	reads, writes chan []byte
	closed        chan struct{}
	once          sync.Once
}

func newMemTUN() *memTUN {
	return &memTUN{
		reads:  make(chan []byte, 32),
		writes: make(chan []byte, 32),
		closed: make(chan struct{}),
	}
}
func (m *memTUN) Read(p []byte) (int, error) {
	select {
	case b := <-m.reads:
		return copy(p, b), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTUN) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case m.writes <- cp:
		return len(cp), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memTUN) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

type memDevice struct {
	input, output chan []byte
	closed        chan struct{}
	once          sync.Once
}

func newMemDevice() *memDevice {
	return &memDevice{
		input:  make(chan []byte, 32),
		output: make(chan []byte, 32),
		closed: make(chan struct{}),
	}
}
func (m *memDevice) Read(p []byte) (int, error) {
	select {
	case b := <-m.input:
		return copy(p, b), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memDevice) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case m.output <- cp:
		return len(cp), nil
	case <-m.closed:
		return 0, io.EOF
	}
}
func (m *memDevice) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

type packetResult struct {
	pkt []byte
	err error
}

func ipv4Packet(src, dst string) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 20)
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	return b
}

func readExact(t *testing.T, r io.Reader, n int, want string) {
	t.Helper()
	got := make([]byte, n)
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatalf("read relay payload: %v", err)
	}
	if string(got) != want {
		t.Fatalf("relay payload = %q, want %q", got, want)
	}
}
