//go:build linux

package tun

import (
	"testing"
	"unsafe"
)

// The kernel's struct ifreq is 40 bytes with ifr_mtu at offset 16. A layout
// regression would make SIOCSIFMTU read or write the wrong field, silently
// leaving the interface at its default MTU.
func TestIfreqMTULayout(t *testing.T) {
	if got := unsafe.Sizeof(ifreqMTU{}); got != 40 {
		t.Fatalf("ifreqMTU size = %d, want 40", got)
	}
	if got := unsafe.Offsetof(ifreqMTU{}.ifrMTU); got != 16 {
		t.Fatalf("ifrMTU offset = %d, want 16", got)
	}
	if got := unsafe.Sizeof(ifreq{}); got != 40 {
		t.Fatalf("ifreq size = %d, want 40", got)
	}
}
