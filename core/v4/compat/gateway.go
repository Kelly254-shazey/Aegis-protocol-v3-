package compat

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// GatewayCandidate identifies a host default IPv4 gateway observed from the OS
// routing table alongside its matching local interface.
type GatewayCandidate struct {
	InterfaceIndex int          `json:"interface_index"`
	InterfaceName  string       `json:"interface_name"`
	LocalAddr      netip.Addr   `json:"local_addr"`
	GatewayAddr    netip.Addr   `json:"gateway_addr"`
	Metric         int          `json:"metric"`
}

// CorrelatedRouter combines local discovery signals with host default-gateway data.
type CorrelatedRouter struct {
	Address          netip.Addr          `json:"address"`
	IsDefaultGateway bool                `json:"is_default_gateway"`
	Gateway          *GatewayCandidate   `json:"gateway,omitempty"`
	SSDP             []SSDPAdvertisement `json:"ssdp,omitempty"`
	MDNS             []MDNSAdvertisement `json:"mdns,omitempty"`
}

// CorrelateDiscovery groups SSDP and mDNS advertisements by source IP and flags
// candidates that match the operating system's active default IPv4 gateway.
func CorrelateDiscovery(gateways []GatewayCandidate, ssdp []LocalRouterDiscovery, mdns []MDNSAdvertisement) []CorrelatedRouter {
	byIP := make(map[netip.Addr]*CorrelatedRouter)
	ensure := func(addr netip.Addr) *CorrelatedRouter {
		if r, ok := byIP[addr]; ok {
			return r
		}
		r := &CorrelatedRouter{Address: addr}
		byIP[addr] = r
		return r
	}
	for i := range gateways {
		gw := gateways[i]
		if !isLocalDiscoveryIPv4(gw.GatewayAddr) {
			continue
		}
		entry := ensure(gw.GatewayAddr)
		entry.IsDefaultGateway = true
		if entry.Gateway == nil || gw.Metric < entry.Gateway.Metric {
			cp := gw
			entry.Gateway = &cp
		}
	}
	for _, disc := range ssdp {
		for _, ad := range disc.Advertisements {
			if ad.Source.IsValid() && isLocalDiscoveryIPv4(ad.Source.Addr()) {
				entry := ensure(ad.Source.Addr())
				entry.SSDP = append(entry.SSDP, ad)
			}
		}
	}
	for _, ad := range mdns {
		if ad.Source.IsValid() && isLocalDiscoveryIPv4(ad.Source.Addr()) {
			entry := ensure(ad.Source.Addr())
			entry.MDNS = append(entry.MDNS, ad)
		}
	}
	out := make([]CorrelatedRouter, 0, len(byIP))
	for _, entry := range byIP {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefaultGateway != out[j].IsDefaultGateway {
			return out[i].IsDefaultGateway
		}
		if out[i].Gateway != nil && out[j].Gateway != nil && out[i].Gateway.Metric != out[j].Gateway.Metric {
			return out[i].Gateway.Metric < out[j].Gateway.Metric
		}
		return out[i].Address.Compare(out[j].Address) < 0
	})
	return out
}

// parseLinuxProcNetRoute parses /proc/net/route for default IPv4 gateways.
func parseLinuxProcNetRoute(raw []byte, ifaces []LocalIPv4Interface) ([]GatewayCandidate, error) {
	byName := make(map[string]LocalIPv4Interface)
	for _, iface := range ifaces {
		if _, exists := byName[iface.Name]; !exists {
			byName[iface.Name] = iface
		}
	}
	var out []GatewayCandidate
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		fields := strings.Fields(scanner.Text())
		if lineNum == 1 || len(fields) < 8 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x0002 == 0 { // RTF_GATEWAY = 0x2
			continue
		}
		gwAddr, err := parseProcRouteHexIPv4(fields[2])
		if err != nil || !isLocalDiscoveryIPv4(gwAddr) {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		cand := GatewayCandidate{
			InterfaceName: fields[0],
			GatewayAddr:   gwAddr,
			Metric:        metric,
		}
		if iface, ok := byName[fields[0]]; ok {
			cand.InterfaceIndex = iface.Index
			cand.LocalAddr = iface.Address
		}
		out = append(out, cand)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Metric != out[j].Metric {
			return out[i].Metric < out[j].Metric
		}
		return out[i].GatewayAddr.Compare(out[j].GatewayAddr) < 0
	})
	return out, nil
}

func parseProcRouteHexIPv4(h string) (netip.Addr, error) {
	if len(h) != 8 {
		return netip.Addr{}, errors.New("invalid hex IPv4 length")
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return netip.Addr{}, errors.New("invalid hex IPv4")
	}
	// /proc/net/route encodes IPv4 addresses in host byte order (little-endian on x86/arm64).
	u := binary.LittleEndian.Uint32(b)
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], u)
	return netip.AddrFrom4(ip), nil
}

// parseWindowsRoutePrint parses `route print -4 0.0.0.0` output for default IPv4 gateways.
func parseWindowsRoutePrint(raw []byte, ifaces []LocalIPv4Interface) ([]GatewayCandidate, error) {
	byLocal := make(map[netip.Addr]LocalIPv4Interface)
	for _, iface := range ifaces {
		byLocal[iface.Address] = iface
	}
	var out []GatewayCandidate
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 5 {
			continue
		}
		if fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		gwAddr, err := netip.ParseAddr(fields[2])
		if err != nil || !isLocalDiscoveryIPv4(gwAddr) {
			continue
		}
		localAddr, err := netip.ParseAddr(fields[3])
		if err != nil || !localAddr.Is4() {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil {
			continue
		}
		cand := GatewayCandidate{
			LocalAddr:   localAddr.Unmap(),
			GatewayAddr: gwAddr.Unmap(),
			Metric:      metric,
		}
		if iface, ok := byLocal[cand.LocalAddr]; ok {
			cand.InterfaceIndex = iface.Index
			cand.InterfaceName = iface.Name
		}
		out = append(out, cand)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Metric != out[j].Metric {
			return out[i].Metric < out[j].Metric
		}
		return out[i].GatewayAddr.Compare(out[j].GatewayAddr) < 0
	})
	return out, nil
}
