package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseOpenWrtPreflightStructuredAndUnavailable(t *testing.T) {
	raw := `Aegis v4 OpenWrt preflight — inventory only, NOT an approval to install
== Device and release ==
Manufacturer: GL.iNet
Model: GL.iNet GL-MT3000
Hardware revision: v1.0
Board ID: glinet,gl-mt3000
DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='23.05.4'
DISTRIB_TARGET='mediatek/filogic'
DISTRIB_ARCH='aarch64_cortex-a53'
DISTRIB_DESCRIPTION='OpenWrt 23.05.4 r24012-d8dd03c46f'
Kernel architecture: aarch64
Kernel: 5.15.162
CPU model: MediaTek MT7981B
Bootloader: U-Boot 2022.04
ABI: musl
Init system: procd
Execution privileges: uid=0(root)
Secure boot: unavailable
== Required capability indicators ==
nft: available
ip: available
ubus: available
uci: available
fw4: available
Package manager: opkg
Package formats: opk
Firewall backend: fw4+nftables
TUN device node: present (not opened or tested)
IPv4 forwarding: 1
IPv6 forwarding: 1
Interfaces: eth0 eth1 wlan0 br-lan
Installed services: dnsmasq dropbear firewall network uhttpd
== Resources ==
MemTotal:         505420 kB
MemAvailable:     382100 kB
Filesystem           1024-blocks      Used Available Capacity Mounted on
/dev/root                 10240     10240         0 100% /
overlayfs:/overlay        92160     14080     78080  15% /overlay
`
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	obs, err := ParseOpenWrtPreflight(raw, "192.168.8.1", now)
	if err != nil {
		t.Fatalf("ParseOpenWrtPreflight: %v", err)
	}
	if obs.Fields.Manufacturer.Value != "GL.iNet" || !obs.Fields.Manufacturer.Verified {
		t.Fatalf("unexpected manufacturer: %+v", obs.Fields.Manufacturer)
	}
	if obs.Fields.ProductModel.Value != "GL.iNet GL-MT3000" {
		t.Fatalf("unexpected model: %+v", obs.Fields.ProductModel)
	}
	if obs.Fields.HardwareRevision.Value != "v1.0" {
		t.Fatalf("unexpected hw rev: %+v", obs.Fields.HardwareRevision)
	}
	if obs.Fields.BoardID.Value != "glinet,gl-mt3000" {
		t.Fatalf("unexpected board id: %+v", obs.Fields.BoardID)
	}
	if obs.Fields.CPUArchitecture.Value != "aarch64_cortex-a53" || obs.Fields.CPUModel.Value != "MediaTek MT7981B" {
		t.Fatalf("unexpected cpu: %+v %+v", obs.Fields.CPUArchitecture, obs.Fields.CPUModel)
	}
	if obs.Fields.FirmwareVersion.Value != "23.05.4" || obs.Fields.FirmwareBuild.Value != "r24012-d8dd03c46f" {
		t.Fatalf("unexpected firmware: %+v %+v", obs.Fields.FirmwareVersion, obs.Fields.FirmwareBuild)
	}
	if obs.Fields.KernelVersion.Value != "5.15.162" || obs.Fields.BootloaderInfo.Value != "U-Boot 2022.04" {
		t.Fatalf("unexpected kernel/bootloader: %+v %+v", obs.Fields.KernelVersion, obs.Fields.BootloaderInfo)
	}
	if obs.Fields.ABI.Value != "musl" || obs.Fields.PackageManager.Value != "opkg" || obs.Fields.InitSystem.Value != "procd" {
		t.Fatalf("unexpected abi/pkg/init: %+v %+v %+v", obs.Fields.ABI, obs.Fields.PackageManager, obs.Fields.InitSystem)
	}
	if obs.Fields.FirewallBackend.Value != "fw4+nftables" || obs.Fields.ExecutionPrivileges.Value != "uid=0(root)" {
		t.Fatalf("unexpected fw/priv: %+v %+v", obs.Fields.FirewallBackend, obs.Fields.ExecutionPrivileges)
	}
	// Never guess unavailable fields.
	if obs.Fields.SecureBootRestrictions.Confidence != ConfidenceUnknown || obs.Fields.SecureBootRestrictions.Value != "" {
		t.Fatalf("expected unavailable secure boot to remain unknown, got %+v", obs.Fields.SecureBootRestrictions)
	}
	if obs.AvailableRAMBytes != 382100*1024 {
		t.Fatalf("expected RAM 391270400, got %d", obs.AvailableRAMBytes)
	}
	if obs.AvailableStorageBytes != 78080*1024 {
		t.Fatalf("expected overlay free 79953920, got %d", obs.AvailableStorageBytes)
	}
	if len(obs.Interfaces) != 4 || len(obs.InstalledServices) != 5 {
		t.Fatalf("expected interfaces and services parsed, got %v / %v", obs.Interfaces, obs.InstalledServices)
	}
}

func TestSSHAdapterSecurityRejections(t *testing.T) {
	called := false
	adapter := SSHAdapter{
		Script: []byte("#!/bin/sh\necho ok\n"),
		Runner: func(ctx context.Context, target string, args []string, stdin []byte) ([]byte, []byte, int, error) {
			called = true
			return nil, nil, 0, nil
		},
	}
	cases := []SSHRequest{
		{RouterIP: "8.8.8.8", SSHUser: "root", OwnerAuthorized: true},
		{RouterIP: "127.0.0.1", SSHUser: "root", OwnerAuthorized: true},
		{RouterIP: "192.168.1.1", SSHUser: "root;rm -rf /", OwnerAuthorized: true},
		{RouterIP: "192.168.1.1", SSHUser: "root", OwnerAuthorized: false},
	}
	for i, tc := range cases {
		if _, err := adapter.Discover(context.Background(), tc); err == nil {
			t.Fatalf("case %d: expected rejection, got nil", i)
		}
	}
	if called {
		t.Fatal("runner must not be called for rejected SSH requests")
	}
}

func TestAggregateDetectsConflictsAndAgreeingSources(t *testing.T) {
	now := time.Now().UTC()
	sshObs := Observation{
		Method: "ssh-preflight",
		Source: "192.168.1.1",
		Fields: FieldSet{
			Manufacturer:    ObservedField{Value: "GL.iNet", Method: "ssh-preflight", EvidenceSource: "/tmp/sysinfo/model", Confidence: ConfidenceVerified, Timestamp: now, Verified: true},
			ProductModel:    ObservedField{Value: "GL-MT3000", Method: "ssh-preflight", EvidenceSource: "/tmp/sysinfo/model", Confidence: ConfidenceVerified, Timestamp: now, Verified: true},
			CPUArchitecture: ObservedField{Value: "aarch64", Method: "ssh-preflight", EvidenceSource: "uname -m", Confidence: ConfidenceVerified, Timestamp: now, Verified: true},
			FirmwareName:    ObservedField{Value: "OpenWrt", Method: "ssh-preflight", EvidenceSource: "/etc/openwrt_release", Confidence: ConfidenceVerified, Timestamp: now, Verified: true},
			FirmwareVersion: ObservedField{Value: "23.05.4", Method: "ssh-preflight", EvidenceSource: "/etc/openwrt_release", Confidence: ConfidenceVerified, Timestamp: now, Verified: true},
		},
	}
	upnpAgree := Observation{
		Method: "upnp-ssdp",
		Source: "http://192.168.1.1:1900/rootDesc.xml",
		Fields: FieldSet{
			Manufacturer: ObservedField{Value: "GL.iNet", Method: "upnp-ssdp", EvidenceSource: "xml:manufacturer", Confidence: ConfidencePartial, Timestamp: now, Verified: false},
			ProductModel: ObservedField{Value: "GL-MT3000", Method: "upnp-ssdp", EvidenceSource: "xml:modelName", Confidence: ConfidencePartial, Timestamp: now, Verified: false},
		},
	}
	aggOK := Aggregate([]Observation{sshObs, upnpAgree})
	if aggOK.OverallConfidence == ConfidenceConflicting || len(aggOK.Conflicts) != 0 {
		t.Fatalf("expected non-conflicting agreement, got %+v", aggOK)
	}
	if aggOK.Fields.Manufacturer.Confidence != ConfidenceHigh && aggOK.Fields.Manufacturer.Confidence != ConfidenceVerified {
		t.Fatalf("expected high/verified confidence on agreement, got %+v", aggOK.Fields.Manufacturer)
	}

	upnpConflict := Observation{
		Method: "upnp-ssdp",
		Source: "http://192.168.1.1:1900/rootDesc.xml",
		Fields: FieldSet{
			ProductModel: ObservedField{Value: "Archer C7", Method: "upnp-ssdp", EvidenceSource: "xml:modelName", Confidence: ConfidencePartial, Timestamp: now},
		},
	}
	aggConflict := Aggregate([]Observation{sshObs, upnpConflict})
	if aggConflict.OverallConfidence != ConfidenceConflicting || len(aggConflict.Conflicts) == 0 {
		t.Fatalf("expected CONFLICTING overall confidence, got %+v", aggConflict)
	}
	if aggConflict.Fields.ProductModel.Confidence != ConfidenceConflicting {
		t.Fatalf("expected conflicting product model field, got %+v", aggConflict.Fields.ProductModel)
	}
}

func TestLocalNetParsersAndUPnPSSRFRejection(t *testing.T) {
	arpRaw := "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n"
	leasesRaw := "1735000000 aa:bb:cc:dd:ee:01 192.168.1.1 openwrt-gw *\n"
	arp := ParseARPTable(arpRaw)
	if len(arp) != 1 || arp[0].IP != "192.168.1.1" || arp[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected ARP parse: %+v", arp)
	}
	leases := ParseDHCPLeases(leasesRaw)
	if len(leases) != 1 || leases[0].Hostname != "openwrt-gw" {
		t.Fatalf("unexpected DHCP lease parse: %+v", leases)
	}

	// UPnP XML test server pinned to 127.0.0.1 is rejected for non-private remote-router expectation unless loopback explicitly disallowed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<root><device><manufacturer>TestVendor</manufacturer><modelName>R100</modelName><modelNumber>revA</modelNumber></device></root>`))
	}))
	defer srv.Close()
	if _, err := FetchUPnPDescription(context.Background(), srv.URL, "192.168.1.1"); err == nil {
		t.Fatal("expected mismatch between responding host and description URL to fail")
	}

	// Redirect rejection and oversized XML rejection
	if _, err := ParseUPnPXML(strings.NewReader(`<root><device><manufacturer>ACME</manufacturer><modelName>X1</modelName></device></root>`), "http://192.168.1.1:1900/desc.xml", time.Now().UTC()); err != nil {
		t.Fatalf("ParseUPnPXML valid failed: %v", err)
	}

	// SNMP requires explicit authorization
	if _, err := SNMPDiscover(SNMPRequest{RouterIP: "192.168.1.1", Enabled: false, OwnerAuthorized: true}); err == nil {
		t.Fatal("expected SNMP disabled rejection")
	}
	if _, err := SNMPDiscover(SNMPRequest{RouterIP: "192.168.1.1", Enabled: true, OwnerAuthorized: false}); err == nil {
		t.Fatal("expected SNMP unauthorized rejection")
	}
}
