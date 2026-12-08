// Package linuxhome defines a dedicated home-router forwarding guard. It does
// not configure addresses, launch a tunnel, change sysctls or manage services.
package linuxhome

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

var ifName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

type Config struct {
	Tunnel  string
	WAN     string
	Source  netip.Prefix
	Source6 netip.Prefix // optional globally routed prefix
}

// Build emits an nftables table scoped to one TUN, IPv4 prefix, and WAN. The
// installed guard drops all traffic from the TUN to the router itself and
// packets not routed to the configured WAN. IPv6 is blocked unless a routed
// global IPv6 source prefix is explicitly configured. It does not establish a
// complete security boundary against other hooks, offload or local services.
func Build(c Config) (string, error) {
	if !ifName.MatchString(c.Tunnel) || !ifName.MatchString(c.WAN) || c.Tunnel == c.WAN || c.Tunnel == "lo" || c.WAN == "lo" {
		return "", errors.New("invalid or identical interface names")
	}
	p := c.Source
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 16 || p.Bits() > 32 {
		return "", errors.New("source must be canonical RFC1918 IPv4 /16 through /32")
	}
	private := false
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		x := netip.MustParsePrefix(s)
		if x.Contains(p.Addr()) && p.Bits() >= x.Bits() {
			private = true
		}
	}
	if !private {
		return "", errors.New("source must belong to RFC1918")
	}
	v6Rules := fmt.Sprintf("iifname \"%s\" meta nfproto != ipv4 counter drop\n", c.Tunnel)
	if c.Source6.IsValid() {
		q := c.Source6
		if !q.Addr().Is6() || q != q.Masked() || q.Bits() < 48 || q.Bits() > 128 || !q.Addr().IsGlobalUnicast() || q.Addr().IsPrivate() || q.Addr().Is4In6() {
			return "", errors.New("IPv6 source must be canonical global unicast /48 through /128")
		}
		v6Rules = fmt.Sprintf("iifname \"%s\" ip6 saddr != %s counter drop\niifname \"%s\" ip6 daddr { ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 } counter drop\n", c.Tunnel, q, c.Tunnel)
	}
	return fmt.Sprintf(`table inet aegis_v4_home {
 chain input_guard {
  type filter hook input priority -200; policy accept;
  iifname "%s" counter drop
 }
 chain forwarding_guard {
  type filter hook forward priority -200; policy accept;
  iifname "%s" oifname != "%s" counter drop
  %s  iifname "%s" ip saddr != %s counter drop
  iifname "%s" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } counter drop
 }
 chain source_nat {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "%s" oifname "%s" ip saddr %s counter masquerade
 }
}
`, c.Tunnel, c.Tunnel, c.WAN, v6Rules, c.Tunnel, p, c.Tunnel, c.Tunnel, c.WAN, p), nil
}

// FW4ForwardRules builds rules for inclusion at fw4 chain-pre/forward. The
// separate home guard must also be installed; these accepts alone are not safe.
func FW4ForwardRules(c Config) (string, error) {
	if _, err := Build(c); err != nil {
		return "", err
	}
	out := fmt.Sprintf("iifname \"%s\" oifname \"%s\" ip saddr %s counter accept\niifname \"%s\" oifname \"%s\" ip daddr %s ct state { established, related } counter accept\n", c.Tunnel, c.WAN, c.Source, c.WAN, c.Tunnel, c.Source)
	if c.Source6.IsValid() {
		out += fmt.Sprintf("iifname \"%s\" oifname \"%s\" ip6 saddr %s counter accept\niifname \"%s\" oifname \"%s\" ip6 daddr %s ct state { established, related } counter accept\n", c.Tunnel, c.WAN, c.Source6, c.WAN, c.Tunnel, c.Source6)
	}
	return out, nil
}
