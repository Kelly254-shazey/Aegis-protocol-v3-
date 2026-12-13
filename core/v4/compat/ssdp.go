package compat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ssdpGroup       = "239.255.255.250:1900"
	ssdpMaxResponse = 4096
	upnpMaxDocument = 64 << 10
	ssdpMaxWait     = 5 * time.Second
)

// SSDPAdvertisement contains untrusted claims received on a local network.
// Location is retained only when it is plain HTTP on the responding device's
// literal source address; callers must not treat this as an identity proof.
type SSDPAdvertisement struct {
	Source   netip.AddrPort `json:"source"`
	Server   string         `json:"server,omitempty"`
	USN      string         `json:"usn,omitempty"`
	ST       string         `json:"st,omitempty"`
	Location string         `json:"location,omitempty"`
}

type LocalIPv4Interface struct {
	Index     int          `json:"index"`
	Name      string       `json:"name"`
	Address   netip.Addr   `json:"address"`
	Prefix    netip.Prefix `json:"prefix"`
	Multicast bool         `json:"multicast"`
}

type LocalRouterDiscovery struct {
	Interface      LocalIPv4Interface  `json:"interface"`
	Advertisements []SSDPAdvertisement `json:"advertisements,omitempty"`
	Error          string              `json:"error,omitempty"`
}

// LocalIPv4Interfaces returns active interfaces with private, shared, or
// link-local IPv4 addresses that are reasonable scopes for local-router
// discovery. It does not pick a router, interface, or profile for the user.
func LocalIPv4Interfaces() ([]LocalIPv4Interface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("enumerate local interfaces: %w", err)
	}
	var candidates []LocalIPv4Interface
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(raw.String())
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			address := prefix.Addr().Unmap()
			if !isLocalDiscoveryIPv4(address) {
				continue
			}
			candidates = append(candidates, LocalIPv4Interface{
				Index: iface.Index, Name: iface.Name, Address: address, Prefix: prefix,
				Multicast: iface.Flags&net.FlagMulticast != 0,
			})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Index != candidates[j].Index {
			return candidates[i].Index < candidates[j].Index
		}
		return candidates[i].Address.Compare(candidates[j].Address) < 0
	})
	return candidates, nil
}

// DiscoverLocalRouters probes multicast-capable local IPv4 interfaces in
// parallel, bounded to eight workers and sixteen interfaces. The application
// must call it only after the owner initiates local-network discovery.
func DiscoverLocalRouters(ctx context.Context, wait time.Duration) ([]LocalRouterDiscovery, error) {
	if ctx == nil || wait <= 0 || wait > ssdpMaxWait {
		return nil, errors.New("invalid local router discovery configuration")
	}
	interfaces, err := LocalIPv4Interfaces()
	if err != nil {
		return nil, err
	}
	candidates := make([]LocalIPv4Interface, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.Multicast {
			candidates = append(candidates, iface)
		}
	}
	if len(candidates) > 16 {
		return nil, errors.New("too many local interfaces for bounded router discovery")
	}
	return discoverOnInterfaces(ctx, candidates, wait, DiscoverSSDP)
}

type ssdpProbe func(context.Context, netip.Addr, time.Duration) ([]SSDPAdvertisement, error)

type ssdpProbeResult struct {
	index int
	ads   []SSDPAdvertisement
	err   error
}

func discoverOnInterfaces(ctx context.Context, interfaces []LocalIPv4Interface, wait time.Duration, probe ssdpProbe) ([]LocalRouterDiscovery, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(interfaces) == 0 {
		return []LocalRouterDiscovery{}, nil
	}
	if len(interfaces) > 16 || wait <= 0 || wait > ssdpMaxWait || probe == nil {
		return nil, errors.New("invalid or excessive local discovery request")
	}
	workers := len(interfaces)
	if workers > 8 {
		workers = 8
	}
	jobs := make(chan int)
	results := make(chan ssdpProbeResult, len(interfaces))
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				ads, err := probe(ctx, interfaces[index].Address, wait)
				results <- ssdpProbeResult{index: index, ads: ads, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i := range interfaces {
			select {
			case jobs <- i:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	out := make([]LocalRouterDiscovery, len(interfaces))
	for i, iface := range interfaces {
		out[i].Interface = iface
	}
	for result := range results {
		out[result.index].Advertisements = result.ads
		if result.err != nil && ctx.Err() == nil {
			out[result.index].Error = result.err.Error()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func isLocalDiscoveryIPv4(address netip.Addr) bool {
	if !address.Is4() {
		return false
	}
	return address.IsPrivate() || address.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(address)
}

// DiscoverSSDP sends one read-only UPnP root-device query from an explicitly
// selected private/link-local IPv4 address. It does not scan hosts or fetch
// advertised URLs. The caller supplies the local interface address so an
// onboarding client can scope discovery to the network the owner selected.
func DiscoverSSDP(ctx context.Context, localAddr netip.Addr, wait time.Duration) ([]SSDPAdvertisement, error) {
	if ctx == nil || !isLocalDiscoveryIPv4(localAddr) {
		return nil, errors.New("SSDP discovery requires an explicit private/shared/link-local IPv4 interface address")
	}
	if wait <= 0 || wait > ssdpMaxWait {
		return nil, fmt.Errorf("SSDP wait must be between 0 and %s", ssdpMaxWait)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	target := netip.MustParseAddrPort(ssdpGroup)
	local := &net.UDPAddr{IP: net.IP(localAddr.AsSlice())}
	conn, err := net.ListenUDP("udp4", local)
	if err != nil {
		return nil, fmt.Errorf("open scoped SSDP socket: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(wait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	cancelWatchDone := make(chan struct{})
	defer close(cancelWatchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-cancelWatchDone:
		}
	}()

	query := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: " + ssdpGroup + "\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: upnp:rootdevice\r\n\r\n"
	if _, err := conn.WriteToUDPAddrPort([]byte(query), target); err != nil {
		return nil, fmt.Errorf("send SSDP discovery request: %w", err)
	}

	seen := make(map[string]struct{})
	results := make([]SSDPAdvertisement, 0, 4)
	buf := make([]byte, ssdpMaxResponse)
	for len(results) < 32 {
		n, source, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			return nil, fmt.Errorf("receive SSDP response: %w", err)
		}
		if !isLocalDiscoveryIPv4(source.Addr()) {
			continue
		}
		ad, err := parseSSDPResponse(buf[:n], source)
		if err != nil {
			continue // Untrusted or unrelated LAN response; keep looking.
		}
		key := ad.Source.String() + "\x00" + ad.USN + "\x00" + ad.ST
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		results = append(results, ad)
	}
	return results, nil
}

func parseSSDPResponse(packet []byte, source netip.AddrPort) (SSDPAdvertisement, error) {
	if len(packet) == 0 || len(packet) > ssdpMaxResponse || !source.IsValid() || !isLocalDiscoveryIPv4(source.Addr()) {
		return SSDPAdvertisement{}, errors.New("invalid SSDP response")
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(packet)), &http.Request{Method: http.MethodGet})
	if err != nil {
		return SSDPAdvertisement{}, fmt.Errorf("parse SSDP response: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return SSDPAdvertisement{}, errors.New("unexpected SSDP response status")
	}
	ad := SSDPAdvertisement{
		Source: source,
		Server: boundedHeader(response.Header.Get("SERVER"), 512),
		USN:    boundedHeader(response.Header.Get("USN"), 512),
		ST:     boundedHeader(response.Header.Get("ST"), 256),
	}
	if ad.USN == "" || ad.ST == "" {
		return SSDPAdvertisement{}, errors.New("SSDP response lacks required identity headers")
	}
	if location := response.Header.Get("LOCATION"); location != "" && len(location) <= 2048 {
		parsed, err := url.Parse(location)
		if err == nil && safeDescriptionURL(parsed, source.Addr()) {
			ad.Location = parsed.String()
		}
	}
	return ad, nil
}

func boundedHeader(value string, max int) string {
	if len(value) > max || strings.ContainsAny(value, "\r\n\x00") {
		return ""
	}
	return strings.TrimSpace(value)
}

func safeDescriptionURL(u *url.URL, source netip.Addr) bool {
	if !isLocalDiscoveryIPv4(source) || u == nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || addr.Unmap() != source.Unmap() {
		return false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// UPnPIdentity performs a bounded, no-redirect GET only to the source address
// that sent the SSDP response. It returns low-confidence hints; description XML
// is unauthenticated and must never by itself authorize provisioning.
func UPnPIdentity(ctx context.Context, ad SSDPAdvertisement) ([]Observation, error) {
	if ctx == nil || !ad.Source.IsValid() || !isLocalDiscoveryIPv4(ad.Source.Addr()) {
		return nil, errors.New("invalid SSDP source")
	}
	location, err := url.Parse(ad.Location)
	if err != nil || !safeDescriptionURL(location, ad.Source.Addr()) {
		return nil, errors.New("description URL is not a safe same-device HTTP URL")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                  nil,
		MaxResponseHeaderBytes: 8 << 10,
		ResponseHeaderTimeout:  3 * time.Second,
		DisableKeepAlives:      true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ad.Source.Addr().String(), locationPort(location)))
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch same-device UPnP description: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("UPnP description returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, upnpMaxDocument+1))
	if err != nil {
		return nil, fmt.Errorf("read UPnP description: %w", err)
	}
	if len(body) > upnpMaxDocument {
		return nil, errors.New("UPnP description exceeds size limit")
	}
	return parseUPnPDescription(body, ad.Source.Addr())
}

func parseUPnPDescription(body []byte, source netip.Addr) ([]Observation, error) {
	if len(body) == 0 || len(body) > upnpMaxDocument || !isLocalDiscoveryIPv4(source) {
		return nil, errors.New("invalid or oversized UPnP description")
	}
	var root struct {
		Device struct {
			Manufacturer    string `xml:"manufacturer"`
			ModelName       string `xml:"modelName"`
			ModelNumber     string `xml:"modelNumber"`
			HardwareVersion string `xml:"hardwareVersion"`
			SoftwareVersion string `xml:"softwareVersion"`
			FirmwareVersion string `xml:"firmwareVersion"`
		} `xml:"device"`
	}
	decoder := xml.NewDecoder(bytes.NewReader(body))
	decoder.Strict = true
	if err := decoder.Decode(&root); err != nil {
		return nil, fmt.Errorf("parse UPnP description XML: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("UPnP description contains trailing XML data")
	}
	device := root.Device
	observations := make([]Observation, 0, 4)
	add := func(field IdentityField, value string) {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 256 || strings.ContainsAny(value, "\r\n\x00") {
			return
		}
		observations = append(observations, Observation{
			Field: field, Value: value, Source: "upnp-description:" + source.String(), Confidence: ConfidenceHint,
		})
	}
	add(FieldManufacturer, device.Manufacturer)
	model := device.ModelNumber
	if model == "" {
		model = device.ModelName
	}
	add(FieldModel, model)
	add(FieldRevision, device.HardwareVersion)
	firmware := device.FirmwareVersion
	if firmware == "" {
		firmware = device.SoftwareVersion
	}
	add(FieldFirmware, firmware)
	return observations, nil
}

func locationPort(location *url.URL) string {
	if port := location.Port(); port != "" {
		return port
	}
	return "80"
}
