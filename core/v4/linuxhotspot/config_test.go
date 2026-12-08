package linuxhotspot

import (
	"net/netip"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	c := Config{Interface: "ap0", SSID: "Home Share", Passphrase: "secure_password_2026", Country: "KE", Channel: 1, Subnet: netip.MustParsePrefix("10.77.0.0/24"), Gateway: netip.MustParseAddr("10.77.0.1"), PoolStart: netip.MustParseAddr("10.77.0.10"), PoolEnd: netip.MustParseAddr("10.77.0.30"), DNS: netip.MustParseAddr("1.1.1.1")}
	host, dns, e := Render(c, "/run/example/leases")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(host, "ap_isolate=1") || !strings.Contains(dns, "port=0") || !strings.Contains(dns, "dhcp-option=6,1.1.1.1") {
		t.Fatal("missing required settings")
	}
	c.SSID = "x\ninterface=wan0"
	if _, _, e = Render(c, "/run/example/leases"); e == nil {
		t.Fatal("accepted injection")
	}
}
