package compat

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseSSDPResponseKeepsOnlySameDeviceHTTPLocation(t *testing.T) {
	source := netip.MustParseAddrPort("192.168.1.1:1900")
	response := "HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=120\r\n" +
		"ST: upnp:rootdevice\r\n" +
		"USN: uuid:router-123::upnp:rootdevice\r\n" +
		"SERVER: ExampleOS/1 UPnP/1.1 Router/2\r\n" +
		"LOCATION: http://192.168.1.1:8080/root.xml\r\n\r\n"
	ad, err := parseSSDPResponse([]byte(response), source)
	if err != nil {
		t.Fatal(err)
	}
	if ad.Source != source || ad.ST != "upnp:rootdevice" || ad.USN == "" || ad.Location != "http://192.168.1.1:8080/root.xml" {
		t.Fatalf("unexpected parsed advertisement: %+v", ad)
	}

	for _, location := range []string{
		"http://example.com/root.xml",
		"http://192.168.1.2/root.xml",
		"http://user:pass@192.168.1.1/root.xml",
		"https://192.168.1.1/root.xml",
	} {
		bad := strings.Replace(response, "http://192.168.1.1:8080/root.xml", location, 1)
		got, err := parseSSDPResponse([]byte(bad), source)
		if err != nil {
			t.Fatal(err)
		}
		if got.Location != "" {
			t.Fatalf("unsafe location %q was retained: %q", location, got.Location)
		}
	}
}

func TestSSDPResponseRequiresIdentityHeadersAndBoundedPacket(t *testing.T) {
	source := netip.MustParseAddrPort("192.168.1.1:1900")
	for _, response := range []string{
		"HTTP/1.1 200 OK\r\nUSN: uuid:router\r\n\r\n",
		"HTTP/1.1 404 Not Found\r\nST: upnp:rootdevice\r\nUSN: uuid:router\r\n\r\n",
	} {
		if _, err := parseSSDPResponse([]byte(response), source); err == nil {
			t.Fatalf("accepted invalid response: %q", response)
		}
	}
	if _, err := parseSSDPResponse(make([]byte, ssdpMaxResponse+1), source); err == nil {
		t.Fatal("accepted oversized datagram")
	}
}

func TestUPnPDescriptionYieldsHintsOnly(t *testing.T) {
	doc := []byte(`<?xml version="1.0"?><root><device><manufacturer>Example Networks</manufacturer><modelName>Gateway X</modelName><modelNumber>GX-10</modelNumber><hardwareVersion>Rev B</hardwareVersion><softwareVersion>2.4.1</softwareVersion></device></root>`)
	observations, err := parseUPnPDescription(doc, netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 4 {
		t.Fatalf("expected four available hints, got %+v", observations)
	}
	want := map[IdentityField]string{
		FieldManufacturer: "Example Networks",
		FieldModel:        "GX-10",
		FieldRevision:     "Rev B",
		FieldFirmware:     "2.4.1",
	}
	for _, observation := range observations {
		if observation.Confidence != ConfidenceHint || observation.Source != "upnp-description:192.168.1.1" {
			t.Fatalf("UPnP claim was incorrectly trusted: %+v", observation)
		}
		if want[observation.Field] != observation.Value {
			t.Fatalf("unexpected observation: %+v", observation)
		}
		delete(want, observation.Field)
	}
	if len(want) != 0 {
		t.Fatalf("missing hints: %+v", want)
	}
}

func TestUPnPDescriptionRejectsMalformedAndOversizedDocuments(t *testing.T) {
	for _, input := range [][]byte{
		[]byte(`<root><device><modelName>bad</root>`),
		[]byte(`<root/><root/>`),
		make([]byte, upnpMaxDocument+1),
	} {
		if _, err := parseUPnPDescription(input, netip.MustParseAddr("192.168.1.1")); err == nil {
			t.Fatalf("accepted invalid document of length %d", len(input))
		}
	}
}

func TestLocalDiscoveryAddressScope(t *testing.T) {
	for address, want := range map[string]bool{
		"192.168.1.2": true,
		"10.0.0.1":    true,
		"100.64.1.2":  true,
		"169.254.1.2": true,
		"8.8.8.8":     false,
		"127.0.0.1":   false,
		"::1":         false,
	} {
		got := isLocalDiscoveryIPv4(netip.MustParseAddr(address))
		if got != want {
			t.Errorf("isLocalDiscoveryIPv4(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestDiscoverOnInterfacesPreservesPerInterfaceResults(t *testing.T) {
	interfaces := []LocalIPv4Interface{
		{Index: 2, Name: "lan0", Address: netip.MustParseAddr("192.168.1.2")},
		{Index: 5, Name: "lan1", Address: netip.MustParseAddr("10.0.0.2")},
	}
	var calls atomic.Int32
	probe := func(_ context.Context, address netip.Addr, _ time.Duration) ([]SSDPAdvertisement, error) {
		calls.Add(1)
		if address == netip.MustParseAddr("10.0.0.2") {
			return nil, errors.New("simulated no response")
		}
		return []SSDPAdvertisement{{Source: netip.MustParseAddrPort("192.168.1.1:1900"), USN: "router", ST: "upnp:rootdevice"}}, nil
	}
	got, err := discoverOnInterfaces(context.Background(), interfaces, time.Second, probe)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || len(got) != 2 || len(got[0].Advertisements) != 1 || got[1].Error == "" {
		t.Fatalf("per-interface results not preserved: calls=%d results=%+v", calls.Load(), got)
	}
}

func TestDiscoveryRejectsUnscopedAddressAndInvalidWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := DiscoverSSDP(ctx, netip.MustParseAddr("8.8.8.8"), time.Second); err == nil {
		t.Fatal("accepted public interface address")
	}
	if _, err := DiscoverSSDP(ctx, netip.MustParseAddr("192.168.1.2"), 10*time.Second); err == nil {
		t.Fatal("accepted excessive discovery window")
	}
}

func TestUPnPIdentityRejectsUnsafeLocationBeforeNetworkAccess(t *testing.T) {
	for _, ad := range []SSDPAdvertisement{
		{Source: netip.MustParseAddrPort("192.168.1.1:1900"), Location: "http://169.254.169.254/latest/meta-data/"},
		{Source: netip.MustParseAddrPort("8.8.8.8:1900"), Location: "http://8.8.8.8/"},
	} {
		if _, err := UPnPIdentity(context.Background(), ad); err == nil {
			t.Fatalf("accepted unsafe description address: %+v", ad)
		}
	}
}
