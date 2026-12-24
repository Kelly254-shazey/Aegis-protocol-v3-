package compat

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	mdnsGroup       = "224.0.0.251:5353"
	mdnsMaxResponse = 4096
)

// MDNSAdvertisement contains unauthenticated mDNS service hints observed on the LAN.
type MDNSAdvertisement struct {
	Source   netip.AddrPort    `json:"source"`
	Service  string            `json:"service,omitempty"`
	Instance string            `json:"instance,omitempty"`
	Host     string            `json:"host,omitempty"`
	Port     uint16            `json:"port,omitempty"`
	TXT      map[string]string `json:"txt,omitempty"`
}

// DiscoverMDNS sends a bounded, read-only multicast DNS PTR query from an
// explicit local IPv4 address for router-related management/HTTP services.
func DiscoverMDNS(ctx context.Context, localAddr netip.Addr, wait time.Duration) ([]MDNSAdvertisement, error) {
	if ctx == nil || !isLocalDiscoveryIPv4(localAddr) {
		return nil, errors.New("mDNS discovery requires an explicit private/shared/link-local IPv4 address")
	}
	if wait <= 0 || wait > ssdpMaxWait {
		return nil, fmt.Errorf("mDNS wait must be between 0 and %s", ssdpMaxWait)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	target := netip.MustParseAddrPort(mdnsGroup)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(localAddr.AsSlice())})
	if err != nil {
		return nil, fmt.Errorf("open scoped mDNS socket: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(wait)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	for _, svc := range []string{"_http._tcp.local", "_openwrt._tcp.local", "_tr064._tcp.local", "_aegis._tcp.local"} {
		q := buildMDNSPTRQuery(svc)
		if _, err := conn.WriteToUDPAddrPort(q, target); err != nil {
			return nil, fmt.Errorf("send mDNS query: %w", err)
		}
	}

	seen := make(map[string]struct{})
	var results []MDNSAdvertisement
	buf := make([]byte, mdnsMaxResponse)
	for len(results) < 32 {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			return nil, fmt.Errorf("receive mDNS response: %w", err)
		}
		if !isLocalDiscoveryIPv4(src.Addr()) {
			continue
		}
		ads, err := parseMDNSResponse(buf[:n], src)
		if err != nil {
			continue
		}
		for _, ad := range ads {
			key := ad.Source.String() + "\x00" + ad.Service + "\x00" + ad.Instance + "\x00" + ad.Host
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			results = append(results, ad)
			if len(results) >= 32 {
				break
			}
		}
	}
	return results, nil
}

func buildMDNSPTRQuery(service string) []byte {
	var pkt [512]byte
	// Header: ID=0, Flags=0, QDCOUNT=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	pos := 12
	for _, label := range strings.Split(strings.TrimSuffix(service, "."), ".") {
		if len(label) == 0 || len(label) > 63 || pos+1+len(label)+5 >= len(pkt) {
			return nil
		}
		pkt[pos] = byte(len(label))
		pos++
		copy(pkt[pos:], label)
		pos += len(label)
	}
	pkt[pos] = 0
	pos++
	binary.BigEndian.PutUint16(pkt[pos:pos+2], 12)  // QTYPE = PTR
	binary.BigEndian.PutUint16(pkt[pos+2:pos+4], 1) // QCLASS = IN
	return pkt[:pos+4]
}

func parseMDNSResponse(packet []byte, source netip.AddrPort) ([]MDNSAdvertisement, error) {
	if len(packet) < 12 || len(packet) > mdnsMaxResponse || !source.IsValid() || !isLocalDiscoveryIPv4(source.Addr()) {
		return nil, errors.New("invalid mDNS packet")
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 == 0 {
		return nil, errors.New("not an mDNS response")
	}
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	ar := int(binary.BigEndian.Uint16(packet[10:12]))
	total := an + ns + ar
	if qd > 32 || total == 0 || total > 64 {
		return nil, errors.New("invalid mDNS section counts")
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := readDNSName(packet, off)
		if err != nil || next+4 > len(packet) {
			return nil, errors.New("malformed mDNS question")
		}
		off = next + 4
	}
	byInstance := make(map[string]*MDNSAdvertisement)
	ensure := func(inst string) *MDNSAdvertisement {
		if ad, ok := byInstance[inst]; ok {
			return ad
		}
		ad := &MDNSAdvertisement{Source: source, Instance: inst}
		byInstance[inst] = ad
		return ad
	}
	for i := 0; i < total; i++ {
		name, next, err := readDNSName(packet, off)
		if err != nil || next+10 > len(packet) {
			return nil, errors.New("malformed mDNS record header")
		}
		rtype := binary.BigEndian.Uint16(packet[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(packet) {
			return nil, errors.New("truncated mDNS rdata")
		}
		rdata := packet[rdataOff : rdataOff+rdlen]
		switch rtype {
		case 12: // PTR
			target, _, err := readDNSName(packet, rdataOff)
			if err == nil && target != "" {
				ad := ensure(target)
				ad.Service = name
			}
		case 33: // SRV
			if rdlen >= 6 {
				port := binary.BigEndian.Uint16(rdata[4:6])
				host, _, err := readDNSName(packet, rdataOff+6)
				if err == nil {
					ad := ensure(name)
					ad.Port = port
					ad.Host = host
				}
			}
		case 16: // TXT
			txt := parseDNSTXT(rdata)
			if len(txt) > 0 {
				ad := ensure(name)
				if ad.TXT == nil {
					ad.TXT = txt
				} else {
					for k, v := range txt {
						ad.TXT[k] = v
					}
				}
			}
		}
		off = rdataOff + rdlen
	}
	var out []MDNSAdvertisement
	for _, ad := range byInstance {
		out = append(out, *ad)
	}
	return out, nil
}

func readDNSName(pkt []byte, off int) (string, int, error) {
	var parts []string
	visited := 0
	curr := off
	jumped := false
	endOff := off
	for {
		if curr < 0 || curr >= len(pkt) {
			return "", 0, errors.New("out of bounds DNS name")
		}
		length := int(pkt[curr])
		if length == 0 {
			if !jumped {
				endOff = curr + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if curr+1 >= len(pkt) {
				return "", 0, errors.New("truncated DNS pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[curr:curr+2]) & 0x3FFF)
			if !jumped {
				endOff = curr + 2
				jumped = true
			}
			curr = ptr
			visited++
			if visited > 16 {
				return "", 0, errors.New("DNS compression loop")
			}
			continue
		}
		if length&0xC0 != 0 || curr+1+length > len(pkt) {
			return "", 0, errors.New("invalid DNS label")
		}
		parts = append(parts, string(pkt[curr+1:curr+1+length]))
		curr += 1 + length
		if len(parts) > 32 {
			return "", 0, errors.New("too many DNS labels")
		}
	}
	return strings.Join(parts, "."), endOff, nil
}

func parseDNSTXT(rdata []byte) map[string]string {
	out := make(map[string]string)
	pos := 0
	for pos < len(rdata) {
		l := int(rdata[pos])
		pos++
		if l == 0 || pos+l > len(rdata) {
			break
		}
		kv := string(rdata[pos : pos+l])
		pos += l
		if k, v, ok := strings.Cut(kv, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" && v != "" && len(k) <= 64 && len(v) <= 256 && !strings.ContainsAny(v, "\r\n\x00") {
				out[strings.ToLower(k)] = v
			}
		}
	}
	return out
}

// MDNSTXTObservations extracts low-confidence identity hints from mDNS TXT keys.
func MDNSTXTObservations(ad MDNSAdvertisement) []Observation {
	if !ad.Source.IsValid() || len(ad.TXT) == 0 {
		return nil
	}
	src := "mdns-txt:" + ad.Source.Addr().String()
	var obs []Observation
	add := func(field IdentityField, keys ...string) {
		for _, k := range keys {
			if v, ok := ad.TXT[k]; ok && strings.TrimSpace(v) != "" {
				obs = append(obs, Observation{Field: field, Value: strings.TrimSpace(v), Source: src, Confidence: ConfidenceHint})
				return
			}
		}
	}
	add(FieldManufacturer, "manufacturer", "mfg", "vendor")
	add(FieldModel, "model", "mdl", "board")
	add(FieldRevision, "revision", "hw", "hwrev")
	add(FieldFirmware, "firmware", "fw", "version")
	add(FieldRegion, "region", "country")
	add(FieldISPCustomization, "isp", "isp_customization")
	return obs
}
