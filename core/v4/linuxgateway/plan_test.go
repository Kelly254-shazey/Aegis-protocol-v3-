package linuxgateway

import (
	"net/netip"
	"strings"
	"testing"
)

func good() Config {
	return Config{Downstream: "ap0", Tunnel: "aegis4", Subnet: netip.MustParsePrefix("10.77.0.0/24"), Table: 177, Priority: 17000}
}
func TestPlan(t *testing.T) {
	p, e := Build(good())
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{
		"iifname \"ap0\" udp sport 68 udp dport 67 counter accept",
		"iifname \"ap0\" counter drop",
		"oifname != \"aegis4\" counter drop",
		"meta nfproto != ipv4 counter drop",
		"ip saddr != 10.77.0.0/24 counter drop",
		"masquerade",
	} {
		if !strings.Contains(p.NFT, s) {
			t.Errorf("missing %q", s)
		}
	}
	if len(p.Commands) != 3 || !strings.Contains(ShellQuoteDisplay(p.Commands[0]), "prohibit") || !strings.Contains(ShellQuoteDisplay(p.Commands[2]), "lookup") {
		t.Fatal("wrong safety ordering")
	}
}
func TestInvalid(t *testing.T) {
	tests := []Config{}
	c := good()
	c.Downstream = "a\"; drop"
	tests = append(tests, c)
	c = good()
	c.Tunnel = c.Downstream
	tests = append(tests, c)
	c = good()
	c.Subnet = netip.MustParsePrefix("0.0.0.0/0")
	tests = append(tests, c)
	c = good()
	c.Subnet = netip.MustParsePrefix("10.77.0.2/24")
	tests = append(tests, c)
	c = good()
	c.Table = 253
	tests = append(tests, c)
	for _, c := range tests {
		if _, e := Build(c); e == nil {
			t.Fatalf("accepted %#v", c)
		}
	}
}
