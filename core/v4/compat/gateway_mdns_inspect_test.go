package compat

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseLinuxProcNetRouteAndCorrelation(t *testing.T) {
	raw := []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
	ifaces := []LocalIPv4Interface{{
		Index: 2, Name: "eth0", Address: netip.MustParseAddr("192.168.1.42"),
		Prefix: netip.MustParsePrefix("192.168.1.42/24"), Multicast: true,
	}}
	gws, err := parseLinuxProcNetRoute(raw, ifaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(gws) != 1 || gws[0].GatewayAddr != netip.MustParseAddr("192.168.1.1") || gws[0].InterfaceIndex != 2 {
		t.Fatalf("unexpected parsed linux gateways: %+v", gws)
	}

	ssdp := []LocalRouterDiscovery{{
		Interface: ifaces[0],
		Advertisements: []SSDPAdvertisement{
			{Source: netip.MustParseAddrPort("192.168.1.1:1900"), USN: "gw", ST: "upnp:rootdevice"},
			{Source: netip.MustParseAddrPort("192.168.1.99:1900"), USN: "tv", ST: "upnp:rootdevice"},
		},
	}}
	mdns := []MDNSAdvertisement{{
		Source: netip.MustParseAddrPort("192.168.1.1:5353"), Service: "_openwrt._tcp.local", Instance: "OpenWrt._openwrt._tcp.local",
		TXT: map[string]string{"manufacturer": "Bananapi", "model": "bananapi,bpi-r4"},
	}}
	correlated := CorrelateDiscovery(gws, ssdp, mdns)
	if len(correlated) != 2 || !correlated[0].IsDefaultGateway || correlated[0].Address != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("gateway correlation failed: %+v", correlated)
	}
	if len(correlated[0].SSDP) != 1 || len(correlated[0].MDNS) != 1 || correlated[1].IsDefaultGateway {
		t.Fatalf("unexpected correlation details: %+v", correlated)
	}
}

func TestParseWindowsRoutePrint(t *testing.T) {
	raw := []byte("===========================================================================\n" +
		"Active Routes:\n" +
		"Network Destination        Netmask          Gateway       Interface  Metric\n" +
		"          0.0.0.0          0.0.0.0      192.168.50.1    192.168.50.88     25\n" +
		"          0.0.0.0          0.0.0.0       10.10.0.1       10.10.0.50      300\n")
	ifaces := []LocalIPv4Interface{{Index: 7, Name: "Wi-Fi", Address: netip.MustParseAddr("192.168.50.88")}}
	gws, err := parseWindowsRoutePrint(raw, ifaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(gws) != 2 || gws[0].GatewayAddr != netip.MustParseAddr("192.168.50.1") || gws[0].InterfaceName != "Wi-Fi" {
		t.Fatalf("unexpected windows gateways: %+v", gws)
	}
}

func TestParseMDNSResponseAndTXTObservations(t *testing.T) {
	// Construct a minimal mDNS response with PTR + TXT records.
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1
	binary.BigEndian.PutUint16(hdr[6:8], 2)      // ANCOUNT=2
	pkt = append(pkt, hdr...)

	writeLabels := func(labels ...string) []byte {
		var b []byte
		for _, l := range labels {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		return append(b, 0)
	}

	svcName := writeLabels("_openwrt", "_tcp", "local")
	instName := writeLabels("router", "_openwrt", "_tcp", "local")

	// Answer 1: PTR _openwrt._tcp.local -> router._openwrt._tcp.local
	pkt = append(pkt, svcName...)
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], 12) // PTR
	binary.BigEndian.PutUint16(rr[2:4], 1)  // IN
	binary.BigEndian.PutUint16(rr[8:10], uint16(len(instName)))
	pkt = append(pkt, rr...)
	pkt = append(pkt, instName...)

	// Answer 2: TXT router._openwrt._tcp.local
	txt1 := "manufacturer=BananaPi"
	txt2 := "model=bananapi,bpi-r4"
	var rdata []byte
	rdata = append(rdata, byte(len(txt1)))
	rdata = append(rdata, txt1...)
	rdata = append(rdata, byte(len(txt2)))
	rdata = append(rdata, txt2...)

	pkt = append(pkt, instName...)
	rr2 := make([]byte, 10)
	binary.BigEndian.PutUint16(rr2[0:2], 16) // TXT
	binary.BigEndian.PutUint16(rr2[2:4], 1)  // IN
	binary.BigEndian.PutUint16(rr2[8:10], uint16(len(rdata)))
	pkt = append(pkt, rr2...)
	pkt = append(pkt, rdata...)

	ads, err := parseMDNSResponse(pkt, netip.MustParseAddrPort("192.168.1.1:5353"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ads) != 1 || ads[0].TXT["model"] != "bananapi,bpi-r4" {
		t.Fatalf("unexpected mDNS parse result: %+v", ads)
	}
	obs := MDNSTXTObservations(ads[0])
	if len(obs) != 2 || obs[0].Confidence != ConfidenceHint {
		t.Fatalf("unexpected TXT observations: %+v", obs)
	}
}

func TestInspectOpenWrtAndUSP(t *testing.T) {
	board := []byte(`{"model":{"id":"bananapi,bpi-r4","name":"BananaPi BPi-R4"}}`)
	rel := []byte("DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.6'\nDISTRIB_TARGET='mediatek/filogic'\nDISTRIB_ARCH='aarch64_cortex-a53'\n")
	mem := []byte("MemTotal:        4096000 kB\nMemFree:         3500000 kB\n")
	df := []byte("/dev/mmcblk0p66        1048576     48576   1000000   5% /overlay\n")
	uname := []byte("aarch64\n")
	pkg := []byte("apk\n")

	runner := &fakeRunner{out: map[string][]byte{
		"cat /etc/board.json":                      board,
		"cat /etc/openwrt_release":                 rel,
		"cat /proc/meminfo":                        mem,
		"df -k /overlay / 2>/dev/null | tail -n 1": df,
		"uname -m": uname,
		"if command -v apk >/dev/null 2>&1; then echo apk; elif command -v opkg >/dev/null 2>&1; then echo opkg; fi": pkg,
	}}
	obs, specs, err := InspectOpenWrt(context.Background(), runner, "ssh:192.168.1.1")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ResolveIdentity(obs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Key.Manufacturer != "BananaPi" || res.Key.Model != "bananapi,bpi-r4" || res.Key.Revision != "mediatek/filogic" || res.Key.Firmware != "OpenWrt 25.12.6" {
		t.Fatalf("unexpected OpenWrt resolved key: %+v", res.Key)
	}
	if specs.Architecture != "aarch64" || specs.PackageManager != "apk" || specs.RAMBytes != 4096000*1024 || specs.FlashFreeBytes != 1000000*1024 {
		t.Fatalf("unexpected hardware specs: %+v", specs)
	}

	usp := []byte(`{"Manufacturer":"Acme","ModelName":"R100","HardwareVersion":"v2","SoftwareVersion":"3.1.0","Region":"EU","ISPCustomization":"none"}`)
	uspObs, err := ParseUSPDeviceInfo(usp, "usp:router-1")
	if err != nil {
		t.Fatal(err)
	}
	uspRes, err := ResolveIdentity(uspObs)
	if err != nil || len(uspRes.Missing) != 0 {
		t.Fatalf("unexpected USP identity resolution: %+v, err=%v", uspRes, err)
	}
}

type fakeRunner struct {
	out map[string][]byte
}

func (f *fakeRunner) Run(_ context.Context, cmd string) ([]byte, error) {
	return f.out[cmd], nil
}
