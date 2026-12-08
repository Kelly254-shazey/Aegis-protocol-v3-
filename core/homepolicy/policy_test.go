package homepolicy

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func v4(src, dst string) []byte {
	b := make([]byte, 20)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	a := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(b[12:16], a[:])
	copy(b[16:20], d[:])
	return b
}
func v6(src, dst string) []byte {
	b := make([]byte, 41)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], 1)
	a := netip.MustParseAddr(src).As16()
	d := netip.MustParseAddr(dst).As16()
	copy(b[8:24], a[:])
	copy(b[24:40], d[:])
	return b
}
func TestAdmission(t *testing.T) {
	p := Policy{AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}, DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	tests := []struct {
		name string
		b    []byte
		want error
	}{
		{"v4", v4("10.77.0.2", "8.8.8.8"), nil}, {"v6", v6("2001:db8:1::2", "2606:4700:4700::1111"), nil},
		{"spoof", v4("10.78.0.2", "8.8.8.8"), ErrDenied}, {"lan", v4("10.77.0.2", "192.168.1.1"), ErrDenied},
		{"multicast", v4("10.77.0.2", "224.0.0.1"), ErrDenied}, {"short", []byte{0x45}, ErrMalformed},
		{"badlength", append(v4("10.77.0.2", "8.8.8.8"), 0), ErrMalformed},
		{"zero ipv6 payload", make([]byte, 40), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := p.Admit(tt.b); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}
func FuzzAdmit(f *testing.F) {
	f.Add([]byte{0x45})
	f.Add(v4("10.77.0.2", "8.8.8.8"))
	f.Fuzz(func(t *testing.T, b []byte) { _ = (Policy{}).Admit(b) })
}

func TestReturnPolicy(t *testing.T) {
	p := Policy{AllowedSources: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}
	if err := p.AdmitReturn(v4("8.8.8.8", "10.77.0.2")); err != nil {
		t.Fatal(err)
	}
	if err := p.AdmitReturn(v4("8.8.8.8", "10.77.1.2")); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := p.AdmitReturn(v4("192.168.1.1", "10.77.0.2")); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}
