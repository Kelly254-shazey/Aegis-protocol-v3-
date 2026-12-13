package compat

import (
	"net/netip"
	"testing"
)

// Fixed, in-scope sources keep the fuzz corpus focused on parser input while
// still exercising the untrusted-input rejection paths.
var (
	fuzzSSDPSource  = netip.MustParseAddrPort("10.0.0.1:1900")
	fuzzMDNSSource  = netip.MustParseAddrPort("10.0.0.1:5353")
	fuzzUPnPSource  = netip.MustParseAddr("10.0.0.1")
	fuzzRouteIfaces = []LocalIPv4Interface{
		{Index: 1, Name: "eth0", Address: netip.MustParseAddr("10.0.0.2"), Prefix: netip.MustParsePrefix("10.0.0.0/24"), Multicast: true},
		{Index: 2, Name: "wlan0", Address: netip.MustParseAddr("192.168.1.10"), Prefix: netip.MustParsePrefix("192.168.1.0/24"), Multicast: true},
	}
)

func FuzzParseSSDPResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:abc::upnp:rootdevice\r\nLOCATION: http://10.0.0.1:80/desc.xml\r\n\r\n"))
	f.Add([]byte(""))
	f.Add([]byte("HTTP/1.1 500 Internal Server Error\r\n\r\n"))
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, _ = parseSSDPResponse(packet, fuzzSSDPSource)
	})
}

func FuzzParseUPnPDescription(f *testing.F) {
	f.Add([]byte(`<root><device><manufacturer>Acme</manufacturer><modelName>R1</modelName></device></root>`))
	f.Add([]byte("<root>"))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = parseUPnPDescription(body, fuzzUPnPSource)
	})
}

func FuzzParseMDNSResponse(f *testing.F) {
	f.Add(buildMDNSPTRQuery("_http._tcp.local"))
	f.Add([]byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, packet []byte) {
		_, _ = parseMDNSResponse(packet, fuzzMDNSSource)
	})
}

func FuzzReadDNSName(f *testing.F) {
	f.Add([]byte{3, 'w', 'w', 'w', 0}, uint16(0))
	f.Add([]byte{0xc0, 0x0c}, uint16(0))
	f.Add([]byte{0xff, 0xff}, uint16(5))
	f.Fuzz(func(t *testing.T, pkt []byte, off uint16) {
		_, _, _ = readDNSName(pkt, int(off))
	})
}

func FuzzParseOpenWrtInspection(f *testing.F) {
	f.Add(
		[]byte(`{"model":{"id":"bananapi,bpi-r4","name":"Banana Pi BPI-R4"}}`),
		[]byte("DISTRIB_TARGET='mediatek/filogic'\nDISTRIB_RELEASE='25.12.6'\nDISTRIB_ARCH='aarch64_cortex-a53'\n"),
		[]byte("MemTotal:       4096000 kB\n"),
		[]byte("/dev/root 1024000 500000 524000 49% /overlay\n"),
		[]byte("aarch64\n"),
		[]byte("apk\n"),
	)
	f.Add([]byte("{}"), []byte(""), []byte(""), []byte(""), []byte(""), []byte(""))
	f.Fuzz(func(t *testing.T, boardJSON, osRelease, meminfo, dfOut, unameOut, pkgMgrOut []byte) {
		_, _, _ = ParseOpenWrtInspection(boardJSON, osRelease, meminfo, dfOut, unameOut, pkgMgrOut, "fuzz")
	})
}

func FuzzParseUSPDeviceInfo(f *testing.F) {
	f.Add([]byte(`{"Manufacturer":"Acme","ModelName":"R1","HardwareVersion":"v2","SoftwareVersion":"1.0"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = ParseUSPDeviceInfo(body, "fuzz")
	})
}

func FuzzParseLinuxProcNetRoute(f *testing.F) {
	f.Add([]byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = parseLinuxProcNetRoute(raw, fuzzRouteIfaces)
	})
}

func FuzzParseWindowsRoutePrint(f *testing.F) {
	f.Add([]byte("===========================================================================\nIPv4 Route Table\n===========================================================================\n          0.0.0.0          0.0.0.0      10.0.0.1     10.0.0.2     25\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = parseWindowsRoutePrint(raw, fuzzRouteIfaces)
	})
}
