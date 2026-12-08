package linuxhome

import (
	"net/netip"
	"strings"
	"testing"
)

func good() Config {
	return Config{Tunnel: "aegis4", WAN: "wan0", Source: netip.MustParsePrefix("10.77.77.2/32")}
}
func TestBuild(t *testing.T) {
	s, e := Build(good())
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"hook input priority -200", `iifname "aegis4" counter drop`, `oifname != "wan0" counter drop`, "meta nfproto != ipv4 counter drop", "ip saddr != 10.77.77.2/32 counter drop", "100.64.0.0/10", "169.254.0.0/16", "masquerade"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
}
func TestReject(t *testing.T) {
	cases := []Config{}
	c := good()
	c.WAN = c.Tunnel
	cases = append(cases, c)
	c = good()
	c.WAN = "wan\"; drop"
	cases = append(cases, c)
	c = good()
	c.Source = netip.MustParsePrefix("0.0.0.0/0")
	cases = append(cases, c)
	c = good()
	c.Source = netip.MustParsePrefix("10.1.1.2/24")
	cases = append(cases, c)
	for _, c := range cases {
		if _, e := Build(c); e == nil {
			t.Fatalf("accepted %#v", c)
		}
	}
}

func TestIPv6SourcePolicy(t *testing.T) {
	c := good()
	c.Source6 = netip.MustParsePrefix("2001:db8:100::/64")
	s, e := Build(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(s, "ip6 saddr != 2001:db8:100::/64") || strings.Contains(s, "meta nfproto != ipv4") {
		t.Fatal("wrong IPv6 guard")
	}
	rules, e := FW4ForwardRules(c)
	if e != nil || !strings.Contains(rules, "ip6 saddr 2001:db8:100::/64") {
		t.Fatal("IPv6 fw4 rules missing")
	}
	c.Source6 = netip.MustParsePrefix("fd00::/64")
	if _, e = Build(c); e == nil {
		t.Fatal("ULA accepted as routed global prefix")
	}
}
