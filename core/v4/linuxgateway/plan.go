// Package linuxgateway builds a narrowly scoped, fail-closed IPv4 forwarding
// configuration. It does not create an access point or configure TUN itself.
package linuxgateway

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var ifName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

type Config struct {
	Downstream string
	Tunnel     string
	Subnet     netip.Prefix
	Subnet6    netip.Prefix // optional home-routed global IPv6 downstream prefix
	Table      int
	Priority   int
}
type Command struct {
	Name string
	Args []string
}
type Plan struct {
	NFT      string
	Commands []Command
}

// Build validates and produces a plan, without modifying the host. Table and
// priorities must be checked for conflicts before applying. IPv6 remains blocked
// unless a home-routed downstream prefix is explicitly provided. Existing flow
// offload and firewall configuration need review.
func Build(c Config) (Plan, error) {
	if !ifName.MatchString(c.Downstream) || !ifName.MatchString(c.Tunnel) || c.Downstream == c.Tunnel || c.Downstream == "lo" || c.Tunnel == "lo" {
		return Plan{}, errors.New("invalid or identical interfaces")
	}
	p := c.Subnet
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 16 || p.Bits() > 30 {
		return Plan{}, errors.New("subnet must be canonical private IPv4 /16 through /30")
	}
	private := false
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		x := netip.MustParsePrefix(s)
		if x.Contains(p.Addr()) && p.Bits() >= x.Bits() {
			private = true
		}
	}
	if !private {
		return Plan{}, errors.New("subnet must belong to RFC1918")
	}
	if c.Table < 1 || c.Table > 252 || c.Priority < 1 || c.Priority > 32764 {
		return Plan{}, errors.New("table must be 1-252 and priority 1-32764")
	}
	if c.Subnet6.IsValid() {
		q := c.Subnet6
		global := netip.MustParsePrefix("2000::/3")
		if !q.Addr().Is6() || q.Addr().Is4In6() || q != q.Masked() || q.Bits() < 48 || q.Bits() > 64 || !global.Contains(q.Addr()) {
			return Plan{}, errors.New("IPv6 subnet must be canonical global unicast /48 through /64")
		}
	}
	v6guard := fmt.Sprintf("iifname \"%s\" meta nfproto != ipv4 counter drop", c.Downstream)
	if c.Subnet6.IsValid() {
		v6guard = fmt.Sprintf("iifname \"%s\" meta nfproto != { ipv4, ipv6 } counter drop\n  iifname \"%s\" ip6 saddr != %s counter drop", c.Downstream, c.Downstream, c.Subnet6)
	}
	// The isolated inet table is installed before any routing changes. A drop
	// verdict is terminal even if another base chain later accepts the packet.
	nft := fmt.Sprintf(`table inet aegis_v4_gateway {
 chain input_guard {
  type filter hook input priority -200; policy accept;
  iifname "%s" udp sport 68 udp dport 67 counter accept
  iifname "%s" counter drop
 }
 chain forward_guard {
  type filter hook forward priority -200; policy accept;
  iifname "%s" oifname != "%s" counter drop
  %s
  iifname "%s" ip saddr != %s counter drop
 }
 chain source_nat {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "%s" oifname "%s" ip saddr %s counter masquerade
 }
}
`, c.Downstream, c.Downstream, c.Downstream, c.Tunnel, v6guard, c.Downstream, p, c.Downstream, c.Tunnel, p)
	table := fmt.Sprint(c.Table)
	pref := fmt.Sprint(c.Priority)
	fallback := fmt.Sprint(c.Priority + 1)
	commands := []Command{
		{"ip", []string{"-4", "rule", "add", "priority", fallback, "iif", c.Downstream, "prohibit"}},
		{"ip", []string{"-4", "route", "add", "default", "dev", c.Tunnel, "table", table}},
		{"ip", []string{"-4", "rule", "add", "priority", pref, "iif", c.Downstream, "lookup", table}},
	}
	if c.Subnet6.IsValid() {
		commands = append(commands,
			Command{"ip", []string{"-6", "rule", "add", "priority", fallback, "iif", c.Downstream, "prohibit"}},
			Command{"ip", []string{"-6", "route", "add", "default", "dev", c.Tunnel, "table", table}},
			Command{"ip", []string{"-6", "rule", "add", "priority", pref, "iif", c.Downstream, "lookup", table}},
		)
	}
	return Plan{NFT: nft, Commands: commands}, nil
}

// ShellQuoteDisplay is strictly for human-readable plans, never for execution.
func ShellQuoteDisplay(cmd Command) string { return cmd.Name + " " + strings.Join(cmd.Args, " ") }
