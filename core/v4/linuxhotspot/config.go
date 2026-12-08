// Package linuxhotspot builds hostapd and dnsmasq configuration for a dedicated
// routed IPv4 hotspot. It neither applies a firewall nor starts programs.
package linuxhotspot

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
var ssidRe = regexp.MustCompile(`^[A-Za-z0-9 _-]{1,32}$`)
var passRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,63}$`)
var countryRe = regexp.MustCompile(`^[A-Z]{2}$`)

type Config struct {
	Interface, SSID, Passphrase, Country string
	Channel                              int
	Subnet                               netip.Prefix
	Gateway, PoolStart, PoolEnd, DNS     netip.Addr
}

// Render intentionally disables dnsmasq DNS proxying: downstream clients get
// the configured DNS IP directly and must route DNS through the home tunnel.
func Render(c Config, leaseFile string) (hostapd, dnsmasq string, err error) {
	if !nameRe.MatchString(c.Interface) || c.Interface == "lo" || !ssidRe.MatchString(c.SSID) || !passRe.MatchString(c.Passphrase) || !countryRe.MatchString(c.Country) || c.Channel < 1 || c.Channel > 11 {
		return "", "", errors.New("invalid interface, SSID, passphrase, country or 2.4GHz channel")
	}
	p := c.Subnet
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 24 || p.Bits() > 29 {
		return "", "", errors.New("subnet must be canonical IPv4 /24 through /29")
	}
	if leaseFile == "" || leaseFile[0] != '/' || len(leaseFile) > 512 {
		return "", "", errors.New("absolute lease path required")
	}
	for _, r := range leaseFile {
		if r == '\n' || r == '\r' || r == '#' {
			return "", "", errors.New("invalid lease path")
		}
	}
	if !c.Gateway.Is4() || !c.PoolStart.Is4() || !c.PoolEnd.Is4() || !p.Contains(c.Gateway) || !p.Contains(c.PoolStart) || !p.Contains(c.PoolEnd) || c.PoolStart.Compare(c.PoolEnd) > 0 {
		return "", "", errors.New("gateway and pool must be ordered IPv4 addresses in subnet")
	}
	netaddr := p.Addr().As4()
	last := netaddr
	mask := net.CIDRMask(p.Bits(), 32)
	for i := 0; i < 4; i++ {
		last[i] |= ^mask[i]
	}
	broadcast := netip.AddrFrom4(last)
	low := c.PoolStart.As4()
	high := c.PoolEnd.As4()
	if binary.BigEndian.Uint32(high[:])-binary.BigEndian.Uint32(low[:]) < 2 {
		return "", "", errors.New("DHCP pool must allow at least three clients")
	}
	if c.Gateway == p.Addr() || c.Gateway == broadcast || c.PoolStart == p.Addr() || c.PoolEnd == broadcast || (c.Gateway.Compare(c.PoolStart) >= 0 && c.Gateway.Compare(c.PoolEnd) <= 0) {
		return "", "", errors.New("pool includes gateway, network or broadcast address")
	}
	if !c.DNS.Is4() || !c.DNS.IsGlobalUnicast() || c.DNS.IsPrivate() || c.DNS.IsLoopback() || c.DNS.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(c.DNS) || netip.MustParsePrefix("198.18.0.0/15").Contains(c.DNS) || netip.MustParsePrefix("0.0.0.0/8").Contains(c.DNS) || netip.MustParsePrefix("240.0.0.0/4").Contains(c.DNS) {
		return "", "", errors.New("DNS must be a public unicast IPv4 address")
	}
	maskIP := net.IP(mask).String()
	hostapd = fmt.Sprintf("interface=%s\ndriver=nl80211\nssid=%s\nhw_mode=g\nchannel=%d\ncountry_code=%s\nieee80211d=1\nap_isolate=1\nauth_algs=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=%s\n", c.Interface, c.SSID, c.Channel, c.Country, c.Passphrase)
	dnsmasq = fmt.Sprintf("interface=%s\nbind-interfaces\nport=0\ndhcp-authoritative\ndhcp-leasefile=%s\ndhcp-range=%s,%s,%s,12h\ndhcp-option=3,%s\ndhcp-option=6,%s\n", c.Interface, leaseFile, c.PoolStart, c.PoolEnd, maskIP, c.Gateway, c.DNS)
	return
}
